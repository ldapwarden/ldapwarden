package ldap

import (
	"strings"
	"testing"
)

func TestNewUserObjectClasses(t *testing.T) {
	got := NewUserObjectClasses([]string{"inetOrgPerson", "posixAccount", "ldapPublicKey", "sambaSamAccount"})
	if strings.Join(got, ",") != "inetOrgPerson,posixAccount" {
		t.Errorf("without shadowAccount managed: %v", got)
	}
	got = NewUserObjectClasses([]string{"inetOrgPerson", "posixAccount", "ShadowAccount"})
	if strings.Join(got, ",") != "inetOrgPerson,posixAccount,shadowAccount" {
		t.Errorf("with shadowAccount managed: %v", got)
	}
}
