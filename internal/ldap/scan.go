package ldap

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

// scanPageSize matches the export's: small enough to stay under a server's size
// limit for the bind identity, large enough that a few thousand entries take a
// handful of round trips.
const scanPageSize = exportPageSize

// scan visits every entry under baseDN matching filter, page by page, without
// holding the whole result: the admin reports read entire collections, and a
// plain Search would stop at olcSizeLimit for any identity but the rootdn —
// answering with a confident report about the first 500 entries.
func (c *Client) scan(baseDN, filter string, attributes []string, visit func(*ldap.Entry)) error {
	conn, err := c.connect()
	if err != nil {
		return err
	}
	paging := ldap.NewControlPaging(scanPageSize)
	request := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, searchTimeLimitSeconds(c.timeout()), false, filter, attributes,
		[]ldap.Control{paging})
	for {
		result, err := conn.Search(request)
		if err != nil {
			if missing := c.asMissingBase(baseDN, err); missing != err {
				return missing
			}
			return fmt.Errorf("scan %s: %w", baseDN, err)
		}
		for _, entry := range result.Entries {
			visit(entry)
		}
		control, ok := ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || len(control.Cookie) == 0 {
			return nil
		}
		paging.SetCookie(control.Cookie)
	}
}
