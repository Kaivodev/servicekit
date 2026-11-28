package main

// These notes are part of -o even when the first real prerequisite fails.
func round11Plan(name string) (checks, notes []string) {
	switch name {
	case "seller-offline":
		return []string{
			"Check the order's channel and the versions on both the seller and platform sides. Reauthenticate the offline command with the seller's TOTP, then pay before taking the channel offline.",
			"Check that going offline and coming back online each increment the seller version by one and leave the platform control_version unchanged. Verify the timestamps on both sides. While offline, record the signed V2 rejection and confirm there are no orders for that merchant order number.",
			"Check the original order's paid_verified_at against the offline timestamp. Verify the release posting, independent authorization and balances. Use a new merchant order number to check that checkout works after the channel comes back online.",
		}, []string{
			"payment/internal/orders/service.go:187-203 also returns NO_CHANNEL when a quote fails or inventory is insufficient. Compare the successful orders on either side of the offline period, the portal status and the quote validity period.",
			"backend/internal/module/payment/epay.go:239 reports the payment channel as unavailable for both NO_CHANNEL and ADAPTER_UNAVAILABLE. The rejection alone cannot identify the cause.",
		}
	case "bot-notices":
		return []string{
			"Check the merchant's private chat and group binding in IAM. Pay for a new order and wait for independent release.",
			"Find both payment.account_notices events by order_id. Match each event_id and sequence to the backend delivery records and check that both chats show sent.",
			"Using the platform order number, verify that each message appears exactly once in each chat. Check the exact merchant order number, fiat amount and merchant proceeds N. Look up the delivery records from the activation review.",
		}, []string{
			"payment/internal/streams/trades.go:121-151 quarantines events when the hold ID, order snapshot or release details do not match. In that case, only the payment receipt notification may arrive.",
			"backend/internal/module/telegram/internal/notices/consumer.go:220-259 sends under a lease and looks up the recipients again. An interruption between sending and recording the delivery can cause a duplicate. A change to the group binding can change who receives the message.",
		}
	case "statement":
		return []string{
			"If statements are available, select the most recent business day with a successful daily close. If a sample is needed, complete a real release and wait for the UTC+8 day to end and the statement to be published.",
			"In the private chat, check the date list and the filename, caption, size and ZIP digest from sendDocument. Match the manifest to the account, date and daily close checkpoint. Verify its signature with the independently published statement public key and check the SHA-256 digests for all three files.",
			"Compare each JSON and CSV posting with the ledger for that day. Send both commands in the bound group and verify that the bot directs the user to private chat without sending a file.",
		}, []string{
			"ledger/internal/checkpoint/scheduler.go:107 creates the daily close checkpoint only after the day ends. An upgrade does not republish previously closed dates (ledger/internal/app/kernel.go:212).",
			"backend/internal/module/telegram/internal/service/statement.go:48-56 checks the RPC size, manifest digest, checkpoint and bot health. A failed check can prevent attachment delivery.",
		}
	case "archived-work":
		return []string{
			"Invite a platform SRE. Use a dedicated demo order and have the upstream keep returning an unknown order status until payment_work exhausts its retry budget.",
			"Page through the platform archive and match both kind and object_id exactly. If the order is still missing at the timeout, report the missing sample and keep the current state and next eligible claim time.",
			"After restoring the upstream, reauthenticate the requeue command with WebAuthn. Verify that the version increases by one and the attempt count resets to zero. Check the actor, reason, previous attempt count and error code in the audit record. Confirm that the worker reclaimed the task from a subsequent attempt or completion record.",
		}, []string{
			"iam/internal/app/migration/sql/000012_account_notifications_permissions.up.sql:8 grants archive access only to platform SREs and administrators. The existing operations user lacks this permission.",
			"payment/internal/workqueue/work.go:175-185 archives a task after its persisted retry budget is exhausted. payment/internal/workqueue/postgres.go:67 increments attempts only when the worker claims the task. A dispatch lease alone does not prove the worker ran.",
		}
	}
	return nil, nil
}
