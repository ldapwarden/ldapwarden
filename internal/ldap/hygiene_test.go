package ldap

import (
	"testing"
	"time"
)

func TestBuildHygieneReport(t *testing.T) {
	in := hygieneInput{
		opts: HygieneOptions{Sudo: true, Netgroups: true},
		users: []hygieneUser{
			{DN: "uid=alice", UID: "alice", UIDNumber: 1001, GIDNumber: 2000, IsPosix: true},
			{DN: "uid=bob", UID: "bob", UIDNumber: 1001, GIDNumber: 2000, IsPosix: true},
			{DN: "uid=carol", UID: "Carol", UIDNumber: 1003, GIDNumber: 4242, IsPosix: true},
			// Not POSIX: no number to collide on.
			{DN: "uid=svc", UID: "svc"},
		},
		groups: []hygieneGroup{
			{DN: "cn=devs", CN: "devs", GIDNumber: 2000, HasGID: true, MemberUIDs: []string{"alice", "carol", "ghost"}},
			{DN: "cn=ops", CN: "ops", GIDNumber: 2001, HasGID: true},
		},
		netgroups: []hygieneNetgroup{
			{DN: "cn=webusers", CN: "webusers", Kind: NetgroupKindUsers, Members: []string{"gone"}},
			{DN: "cn=webhosts", CN: "webhosts", Kind: NetgroupKindHosts},
		},
		sudoRoles: []hygieneSudoRole{
			{
				DN: "cn=r1", CN: "r1",
				Users: []string{"ALL", "alice", "!bob", "#1001", "%#2000", "%devs", "%Ops", "%nobody", "departed", "+webusers", "+missing"},
				Host:  []string{"ALL", "+webhosts", "+webusers"},
			},
		},
	}

	report := buildHygieneReport(in, time.Now())

	got := map[string][]string{}
	for _, f := range report.Findings {
		for _, item := range f.Items {
			got[f.Code] = append(got[f.Code], item.Name+": "+item.Detail)
		}
	}
	want := map[string][]string{
		HygieneDuplicateUIDNumber:   {"alice: uidNumber 1001, also held by bob", "bob: uidNumber 1001, also held by alice"},
		HygieneDanglingMemberUID:    {"devs: memberUid ghost"},
		HygieneMissingPrimaryGroup:  {"Carol: gidNumber 4242"},
		HygieneDanglingNestedNG:     {"webusers: memberNisNetgroup gone"},
		HygieneDanglingSudoGroup:    {"r1: sudoUser %nobody"},
		HygieneDanglingSudoUser:     {"r1: sudoUser departed"},
		HygieneDanglingSudoNetgroup: {"r1: sudoUser +missing"},
		HygieneNetgroupWrongSide:    {"r1: sudoHost +webusers is a netgroup of users"},
	}
	for code, items := range want {
		if len(got[code]) != len(items) {
			t.Errorf("%s: got %q, want %q", code, got[code], items)
			continue
		}
		for i := range items {
			if got[code][i] != items[i] {
				t.Errorf("%s: got %q, want %q", code, got[code], items)
				break
			}
		}
	}
	for code := range got {
		if _, ok := want[code]; !ok {
			t.Errorf("unexpected finding %s: %q", code, got[code])
		}
	}
	if report.Findings[0].Code != HygieneDuplicateUIDNumber {
		t.Errorf("first finding is %s, want the critical one", report.Findings[0].Code)
	}
}

func TestBuildHygieneReportSkipsNetgroupChecksWithoutNetgroups(t *testing.T) {
	in := hygieneInput{
		opts:      HygieneOptions{Sudo: true, Netgroups: false},
		sudoRoles: []hygieneSudoRole{{DN: "cn=r", CN: "r", Users: []string{"+anything"}, Host: []string{"+hosts"}}},
	}
	report := buildHygieneReport(in, time.Now())
	if len(report.Findings) != 0 {
		t.Fatalf("netgroup references reported without a netgroup list: %+v", report.Findings)
	}
}
