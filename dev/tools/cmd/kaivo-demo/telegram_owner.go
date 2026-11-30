package main

import "strconv"

type legacyRole struct {
	Role, Resolution string
	Adopted          int64            `json:"adopted_bot_id"`
	MinOrder         *int64           `json:"min_order"`
	Rows             map[string]int64 `json:"key_zero_rows"`
}

type ownerCommand func(string, string, ...string) []byte

// The mock driver numbers updates from a millisecond timestamp. Real Telegram
// IDs are far smaller, so a smaller ID means another bot wrote part of the history.
const mockUpdateFloor = int64(1_000_000_000_000)

const telegramOwnerDB = "AIPAY_IAM_TELEGRAM_BOTS_DATABASE_URL"

// Run after IAM migration, before a new backend can write Telegram history.
func adoptLegacyBots(owner ownerCommand) {
	var roles []legacyRole
	decode(owner("iam", telegramOwnerDB, "telegram-bots", "status"), &roles)
	expected := map[string]int64{merchantBot: merchantBotID, upstreamBot: upstreamBotID}
	for _, r := range roles {
		id, ok := expected[r.Role]
		require(ok && len(r.Rows) > 0, "unexpected IAM Telegram ceremony status")
		delete(expected, r.Role)
		if r.Resolution == "adopted" && r.Adopted == id {
			continue
		}
		require(r.Resolution == "unresolved", "IAM refused Telegram adoption for "+r.Role+": conflicting legacy resolution")
		for _, n := range r.Rows {
			if n > 0 {
				require(r.MinOrder != nil && *r.MinOrder >= mockUpdateFloor,
					"IAM key-zero history of "+r.Role+" is not only from the mock bot; run telegram-bots status and seal or adopt it by hand")
				adoptLegacyRole(owner, r.Role, id)
				break
			}
		}
	}
	require(len(expected) == 0, "missing IAM Telegram ceremony status")
}

func adoptLegacyRole(owner ownerCommand, role string, id int64) {
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(failure); !ok {
				panic(v)
			}
			stop("IAM refused %s key-zero adoption for bot %d; inspect telegram-bots status with the IAM owner connection", role, id)
		}
	}()
	var result []legacyRole
	decode(owner("iam", telegramOwnerDB, "telegram-bots", "adopt", "--role", role, "--bot-id", strconv.FormatInt(id, 10)), &result)
	require(len(result) == 1 && result[0].Role == role && result[0].Resolution == "adopted" && result[0].Adopted == id, "unexpected adoption result")
}
