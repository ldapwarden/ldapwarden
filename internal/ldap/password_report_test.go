package ldap

import (
	"testing"
	"time"
)

func TestBuildPasswordReport(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	recent := now.AddDate(0, -1, 0)
	old := now.AddDate(-2, 0, 0)

	accounts := []passwordFacts{
		{UID: "clear", Hashes: ClassifyPasswordHashes([]string{"hunter2"}), ChangedAt: &recent},
		{UID: "ssha", Hashes: ClassifyPasswordHashes([]string{"{SSHA}x"}), ChangedAt: &old},
		// The weakest value decides: a bind succeeds against any of them.
		{UID: "mixed", Hashes: ClassifyPasswordHashes([]string{"{CRYPT}$6$s$h", "{MD5}x"}), ChangedAt: &recent},
		{UID: "good", Hashes: ClassifyPasswordHashes([]string{"{ARGON2}$argon2id$x"}), ChangedAt: &recent, MustChange: true},
		{UID: "samba", Hashes: ClassifyPasswordHashes([]string{"{CRYPT}$y$s$h"}), HasNTHash: true},
		{UID: "nopass"},
	}

	report := buildPasswordReport(accounts, now, 0)

	if report.Accounts != 6 || report.WithPassword != 5 {
		t.Fatalf("accounts=%d withPassword=%d, want 6 and 5", report.Accounts, report.WithPassword)
	}
	if report.MaxAgeDays != DefaultPasswordMaxAgeDays {
		t.Errorf("maxAgeDays=%d, want the default", report.MaxAgeDays)
	}

	want := map[string][]string{
		FindingCleartext:    {"clear"},
		FindingWeakHash:     {"mixed", "ssha"},
		FindingNTHash:       {"samba"},
		FindingStale:        {"ssha"},
		FindingMustChange:   {"good"},
		FindingNoChangeDate: {"samba"},
		FindingNoPassword:   {"nopass"},
	}
	got := map[string][]string{}
	for _, f := range report.Findings {
		for _, a := range f.Accounts {
			got[f.Code] = append(got[f.Code], a.UID)
		}
		if f.Count != len(f.Accounts) {
			t.Errorf("%s: count %d but %d accounts listed", f.Code, f.Count, len(f.Accounts))
		}
	}
	for code, uids := range want {
		if len(got[code]) != len(uids) {
			t.Errorf("%s: got %v, want %v", code, got[code], uids)
			continue
		}
		for i := range uids {
			if got[code][i] != uids[i] {
				t.Errorf("%s: got %v, want %v", code, got[code], uids)
			}
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected findings: %v", got)
	}

	// Most severe first.
	if report.Findings[0].Code != FindingCleartext {
		t.Errorf("first finding is %s, want cleartext", report.Findings[0].Code)
	}
	if report.Schemes[0].Scheme != "CLEARTEXT" {
		t.Errorf("first scheme is %s, want the weakest one", report.Schemes[0].Scheme)
	}
}

func TestBuildPasswordReportCapsListsButNotCounts(t *testing.T) {
	accounts := make([]passwordFacts, reportAccountLimit+5)
	for i := range accounts {
		accounts[i] = passwordFacts{UID: "u", Hashes: ClassifyPasswordHashes([]string{"plain"})}
	}
	report := buildPasswordReport(accounts, time.Now(), 30)
	f := report.Findings[0]
	if f.Count != reportAccountLimit+5 || len(f.Accounts) != reportAccountLimit || !f.Truncated {
		t.Fatalf("count=%d listed=%d truncated=%v", f.Count, len(f.Accounts), f.Truncated)
	}
}
