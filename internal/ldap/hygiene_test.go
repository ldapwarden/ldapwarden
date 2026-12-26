package ldap

import (
	"strings"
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

func TestBuildHygieneReportServicesAndHosts(t *testing.T) {
	in := hygieneInput{
		opts: HygieneOptions{Sudo: true, Netgroups: true, Hosts: true},
		users: []hygieneUser{
			{DN: "uid=backup,ou=People", UID: "backup"},
			{DN: "uid=Backup,ou=services", UID: "Backup", Service: true},
			{DN: "uid=monitor,ou=services", UID: "monitor", Service: true},
		},
		hostNames: map[string]bool{"web01": true, "web01.example.org": true},
		hostCount: 1,
		netgroups: []hygieneNetgroup{
			{DN: "cn=web", CN: "web", Kind: NetgroupKindHosts, TripleHosts: []string{"WEB01", "db09"}},
		},
		sudoRoles: []hygieneSudoRole{{
			DN: "cn=r", CN: "r",
			// A service account is a valid sudoUser.
			Users: []string{"monitor"},
			Host:  []string{"ALL", "web01.example.org", "192.0.2.10", "10.0.0.0/8", "web*", "+web", "gone01"},
		}},
	}
	report := buildHygieneReport(in, time.Now())

	got := map[string][]string{}
	for _, f := range report.Findings {
		for _, item := range f.Items {
			got[f.Code] = append(got[f.Code], item.Kind+" "+item.Name+": "+item.Detail)
		}
	}
	want := map[string][]string{
		HygieneDuplicateUID: {
			"user backup: uid also held by uid=Backup,ou=services",
			"service Backup: uid also held by uid=backup,ou=People",
		},
		HygieneDanglingSudoHost:   {"sudorole r: sudoHost gone01"},
		HygieneDanglingTripleHost: {"netgroup web: triple host db09"},
	}
	if len(got) != len(want) {
		t.Fatalf("findings = %q", got)
	}
	for code, items := range want {
		if strings.Join(got[code], "|") != strings.Join(items, "|") {
			t.Errorf("%s: got %q, want %q", code, got[code], items)
		}
	}
	if report.Scanned.Users != 1 || report.Scanned.Services != 2 || report.Scanned.Hosts != 1 {
		t.Errorf("scanned = %+v", report.Scanned)
	}
}

func TestBuildHygieneReportUneditableClasses(t *testing.T) {
	in := hygieneInput{
		opts: HygieneOptions{
			UserClasses:  []string{"inetorgperson", "posixAccount", "eduPerson"},
			GroupClasses: []string{"posixGroup"},
		},
		users: []hygieneUser{
			// Superiors, and a difference of case, are not findings.
			{DN: "uid=clean", UID: "clean", Classes: []string{"top", "person", "organizationalPerson", "inetOrgPerson", "PosixAccount"}},
			{DN: "uid=shadow", UID: "shadow", Classes: []string{"inetOrgPerson", "shadowAccount", "sambaSamAccount"}},
			// Configuring a class the app has no form for does not make it editable.
			{DN: "uid=both", UID: "both", Classes: []string{"inetOrgPerson", "shadowAccount", "eduPerson"}},
			{DN: "uid=svc", UID: "svc", Service: true},
		},
		groups: []hygieneGroup{
			{DN: "cn=plain", CN: "plain", Classes: []string{"top", "posixGroup"}},
			{DN: "cn=win", CN: "win", Classes: []string{"posixGroup", "sambaGroupMapping"}},
		},
	}
	report := buildHygieneReport(in, time.Now())

	got := map[string]string{}
	for _, f := range report.Findings {
		var items []string
		for _, item := range f.Items {
			items = append(items, item.Kind+" "+item.Name+": "+item.Detail)
		}
		got[f.Code] = strings.Join(items, "|")
	}
	want := map[string]string{
		HygieneHiddenClass: "user both: objectClass shadowAccount|" +
			"user shadow: objectClass sambaSamAccount, shadowAccount|" +
			"group win: objectClass sambaGroupMapping",
		HygieneUnsupportedClass: "user both: objectClass eduPerson",
	}
	if len(got) != len(want) {
		t.Fatalf("findings = %q", got)
	}
	for code := range want {
		if got[code] != want[code] {
			t.Errorf("%s: got %q, want %q", code, got[code], want[code])
		}
	}
}
