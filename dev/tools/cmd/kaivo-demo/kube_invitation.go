package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Replacing identifies an unfinished reissue. A restarted command resumes its
// creation and approval keys until it publishes or reports a handoff failure.
type invitationCheckpoint struct {
	ID          string   `json:"id,omitempty"`
	CreateKey   string   `json:"create_key,omitempty"`
	ApprovalKey string   `json:"approval_key,omitempty"`
	Replacing   bool     `json:"replacing,omitempty"`
	Published   bool     `json:"published,omitempty"`
	CleanupIDs  []string `json:"cleanup_ids,omitempty"`
}

func (d *driver) checkInvitationEnvironment(k *kubeEnvironment, kind string) {
	ns := k.namespaces["business"]
	backend := k.data(ns, "configmap", "backend-config")
	iam := k.data(ns, "configmap", "iam-config")
	require(backend["AIPAY_ENVIRONMENT"] == "development", "invite requires backend AIPAY_ENVIRONMENT=development")
	require(iam["AIPAY_ENVIRONMENT"] == "development", "invite requires iam AIPAY_ENVIRONMENT=development")
	_, directorySet := iam["AIPAY_IAM_EMAIL_DIRECTORY"]
	require(!directorySet, "invite requires AIPAY_IAM_EMAIL_DIRECTORY to be unset")
	host := "mailpit." + k.namespaces["sim"] + ".svc"
	addr := iam["AIPAY_IAM_EMAIL_SMTP_ADDR"]
	require(addr == host+":1025" || addr == host+".cluster.local:1025", "AIPAY_IAM_EMAIL_SMTP_ADDR must point to the sim namespace Mailpit on port 1025")
	require(backend["AIPAY_PLATFORM_ORIGIN"] != "", "invite requires AIPAY_PLATFORM_ORIGIN in backend-config")
	require(kind != "seller" || backend["AIPAY_SELLER_ORIGIN"] != "", "seller invite requires AIPAY_SELLER_ORIGIN in backend-config")
	d.origins = readPortalOrigins(backend)
	public := kubeOrigin(publicOriginKey, "")
	require(strings.HasPrefix(public, "https://") && public == d.origins.merchant, publicOriginKey+" must match the HTTPS AIPAY_TOTP_ENROLLMENT_ORIGIN of this backend")
}

func (d *driver) prepareInvitationRequest(req invitationRequest, reissue bool) (invitationRequest, string, invitationCheckpoint) {
	account := d.requireInvitationSetup()
	req.Email = strings.ToLower(req.Email)
	if req.Kind == "seller" {
		require(req.Email == strings.ToLower(d.required("seller-email")), "Kubernetes invites only the setup seller. Another seller requires mock Telegram.")
		req.SellerAccountID = account
	}
	req.Roles = slices.Clone(req.Roles)
	slices.Sort(req.Roles)
	key := req.checkpointKey()
	var prior invitationCheckpoint
	d.read(key, &prior)
	dir := filepath.Join(d.dir, "invitations")
	info, err := os.Lstat(dir)
	if !errors.Is(err, os.ErrNotExist) {
		check(err)
		require(info.IsDir() && privateDir(dir), "invitations directory must be owned by you with mode 0700")
		if !prior.Published {
			// Includes a crash after the exclusive link but before checkpointing.
			if found := publishedInvitationID(dir, req); found != "" {
				require(prior.ID == "" || prior.ID == found, "published invitation differs from checkpoint")
				prior.ID, prior.Published = found, true
			}
		}
	}
	require(prior.ID == "" || canonicalID(prior.ID), "invalid saved invitation ID")
	require(!reissue || prior.ID != "" || prior.Replacing, "--reissue requires a previous invitation for this request")
	return req, key, prior
}

func (d *driver) kubeInvite(k *kubeEnvironment, req invitationRequest, reissue bool) {
	// Restored setup state may have no lock file. Finish preflight before
	// creating it, then reread the checkpoint under the normal driver lock.
	d.prepareInvitationRequest(req, reissue)
	d.checkInvitationEnvironment(k, req.Kind)
	lock := roleLock(d.dir, "driver.lock")
	defer lock.Close()
	d.loadState()
	req, key, prior := d.prepareInvitationRequest(req, reissue)
	k.startServiceForwards(invitationForwards)
	dir := filepath.Join(d.dir, "invitations")
	if prior.Published {
		// Record handoffs recovered from disk before moving them.
		d.finishInvitation(k, key, &prior)
	}
	if prior.Published || reissue && prior.ID != "" {
		path := filepath.Join(dir, prior.ID+".json")
		status, version := d.invitationStatus(prior.ID)
		if status == "accepted" {
			stop("invitation accepted: %s. This person already has an account. Use the admin portal to change roles. --reissue is unavailable.", path)
		}
		if !reissue {
			if status == "live" {
				stop("invitation already published and still live: %s", path)
			}
			stop("invitation %s: %s. Use --reissue to create another.", status, path)
		}
		if !prior.Replacing || status != "live" {
			d.supersedeInvitation(dir, prior.ID, status, version)
			prior = invitationCheckpoint{Replacing: true}
		}
	}
	dir = invitationDirectory(d.dir)
	if prior.CreateKey == "" {
		prior.CreateKey, prior.ApprovalKey = id(), id()
		d.put(key, prior)
	}
	// An observed export failure (for example an empty Mailpit) lets the
	// operator explicitly replace this ID. A process crash leaves Replacing
	// intact, so retrying the interrupted --reissue finishes the same ID.
	defer func() {
		if prior.Replacing && prior.ID != "" && d.ctx.Err() == nil {
			prior.Replacing = false
			d.put(key, prior)
		}
	}()
	invID, recipient := d.issueInvitation(req, func(admin, path string, body object) object {
		requestKey := prior.CreateKey
		if admin == "admin2" {
			requestKey = prior.ApprovalKey
		}
		return d.browser(admin).api("POST", path, requestKey, body)
	}, func(invID string) {
		require(prior.ID == "" || prior.ID == invID, "unexpected invitation ID from IAM")
		prior.ID = invID
		d.put(key, prior) // Durable before approval or mail retrieval.
	})
	outbox := d.invitationMailID(recipient, invID)
	require(canonicalID(outbox), "invalid IAM mail ID")
	messages, token := k.waitInvitationMail(outbox, recipient)
	prior.CleanupIDs = messages
	d.put(key, prior)
	origin, expiry := d.inspectInvitation(req, token)
	path := writeInvitation(dir, invitationFile{invitationRequest: req, InvitationID: invID, Origin: origin,
		Token: token, CreatedAt: time.Now().UTC(), ExpiresAt: &expiry})
	d.finishInvitation(k, key, &prior)
	fmt.Println(path)
}

func (d *driver) finishInvitation(k *kubeEnvironment, key string, prior *invitationCheckpoint) {
	cleanup := prior.CleanupIDs
	if len(cleanup) > 0 && k.deleteInvitationMail(cleanup) {
		cleanup = nil
	}
	*prior = invitationCheckpoint{ID: prior.ID, Published: true, CleanupIDs: cleanup}
	if !bytes.Equal(d.data[key], encoded(*prior)) {
		d.put(key, prior)
	}
}

func (d *driver) invitationStatus(invID string) (string, int64) {
	rows := d.rows("iam", "iam_invitations", "SELECT status, version, expires_at FROM iam_invitations WHERE id=$1", invID)
	require(len(rows) == 1, "cannot establish previous invitation status")
	row := rows[0]
	expires, err := time.Parse(time.RFC3339Nano, str(row, "expires_at"))
	require(err == nil, "invalid IAM invitation expiry")
	version := num(row, "version")
	require(version > 0, "invalid IAM invitation version")
	switch num(row, "status") {
	case 1, 2: // Awaiting approval or pending.
		if time.Now().Before(expires) {
			return "live", version
		}
		return "expired", version
	case 3:
		return "accepted", version
	case 4:
		return "revoked", version
	case 5:
		return "expired", version
	default:
		stop("unknown IAM invitation status")
		return "", 0
	}
}

func (d *driver) revokeInvitation(invID string, version int64) {
	d.login("admin1")
	b := d.browser("admin1")
	path := "/invitations/" + invID
	status, out, _ := b.portalExchange("DELETE", path, b.portalLabel(path), id(), object{"expected_version": version}, "")
	var env struct {
		Code int
		Data object
	}
	err := decodeJSON(out, &env)
	require(status != 409 && env.Code != 409, "invitation version conflict. Rerun with --reissue.")
	require(err == nil && status == 200 && env.Code == 200 && env.Data["id"] == invID && env.Data["status"] == "revoked",
		"could not confirm invitation revocation. Rerun with --reissue.")
}

// Check both names before revoking a live invitation. Link and unlink in the
// same directory for a no-overwrite rename. A crash between them leaves two
// names for the same inode, so a retry can finish the rename.
func (d *driver) supersedeInvitation(dir, invID, status string, version int64) {
	src := filepath.Join(dir, invID+".json")
	dst := filepath.Join(dir, invID+".superseded.json")
	info, err := os.Lstat(src)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		check(err)
	}
	linked := false
	if info != nil {
		require(info.Mode().IsRegular() && info.Mode().Perm() == 0600, "expected a private invitation file")
		other, err := os.Lstat(dst)
		if !errors.Is(err, os.ErrNotExist) {
			check(err)
			require(os.SameFile(info, other), "superseded invitation file already exists")
			linked = true
		}
	}
	if status == "live" {
		d.revokeInvitation(invID, version)
	}
	if info != nil {
		if !linked {
			check(os.Link(src, dst))
		}
		check(os.Remove(src))
	}
}

func (d *driver) inspectInvitation(req invitationRequest, token string) (string, time.Time) {
	b := d.newBrowser(req.Kind)
	b.ephemeral = true
	path := "/auth/invitations/inspect"
	status, out, _ := b.portalExchange("POST", path, b.portalLabel(path), "", object{"token": token}, "")
	var env struct {
		Code int
		Data struct {
			Email           string
			Kind            string
			PlatformRoles   []string  `json:"platform_roles"`
			SellerAccountID string    `json:"seller_account_id"`
			ExpiresAt       time.Time `json:"expires_at"`
		}
	}
	const failed = "no live link can be exported: portal inspection"
	require(decodeJSON(out, &env) == nil && status == 200 && env.Code == 200, failed+" failed")
	v := env.Data
	require(v.Email == req.Email, failed+" returned a different recipient")
	if req.Kind == "platform" {
		slices.Sort(v.PlatformRoles)
		require(v.Kind == "platform_staff" && slices.Equal(v.PlatformRoles, req.Roles), failed+" returned a different kind or roles")
	} else {
		require(v.Kind == "seller" && v.SellerAccountID == req.SellerAccountID, failed+" returned a different kind or seller account")
	}
	require(time.Now().Before(v.ExpiresAt), failed+" returned an expired or missing expiry")
	return b.origin, v.ExpiresAt
}
