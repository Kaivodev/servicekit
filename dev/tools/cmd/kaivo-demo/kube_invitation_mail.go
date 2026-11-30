package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"
)

// IAM delivers at least once, so Mailpit can hold several copies of one outbox
// message. A message arriving between two pages can also repeat an entry.
func (k *kubeEnvironment) waitInvitationMail(outbox, recipient string) ([]string, string) {
	var messages []string
	found := pollUntil(k.pause, 90*time.Second, func() bool {
		k.visitMail(func(m mailpitMessage) bool {
			if m.MessageID == outbox+"@iam" && !slices.Contains(messages, m.ID) {
				require(mailpitID.MatchString(m.ID) && m.addressedTo(recipient), "unexpected Mailpit invitation delivery")
				messages = append(messages, m.ID)
			}
			return true // A later page may contain another copy.
		})
		return len(messages) > 0
	})
	require(found, "no live link can be exported: Mailpit may have been restarted (mail is stored in an emptyDir). --reissue revokes this invitation and creates another")
	var token string
	for _, message := range messages {
		body := k.mailText(message)
		require(matchesMail(body, recipient, invitationSubject), "unexpected IAM invitation mail recipient or subject")
		next := mailToken(body)
		require(token == "" || next == token, "conflicting copies of the IAM invitation mail")
		token = next
	}
	return messages, token
}

func (k *kubeEnvironment) deleteInvitationMail(messages []string) bool {
	// Mailpit interprets an empty ID list as a request to clear the mailbox.
	invalid := func(id string) bool { return !mailpitID.MatchString(id) }
	if len(messages) > 0 && !slices.ContainsFunc(messages, invalid) {
		req, err := http.NewRequestWithContext(k.ctx, http.MethodDelete, "http://"+k.local(3)+"/api/v1/messages",
			bytes.NewReader(encoded(object{"IDs": messages})))
		check(err)
		req.Header.Set("Content-Type", "application/json")
		res, err := k.doHTTP(localHTTP, req)
		if err == nil {
			defer res.Body.Close()
			if res.StatusCode >= 200 && res.StatusCode < 300 {
				return true
			}
		}
	}
	fmt.Fprintln(os.Stderr, "Warning: could not remove the invitation message from Mailpit.")
	return false
}
