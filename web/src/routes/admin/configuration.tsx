import { createFileRoute } from '@tanstack/react-router'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Building, Clock, Database, Key, KeyRound, Loader2, Mail, Send, Server } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { DetailSkeleton } from '@/components/ui/skeleton'
import { ConfigField } from '@/components/admin/config-field'
import { AdminPageHeader } from '@/components/admin/admin-page-header'

export const Route = createFileRoute('/admin/configuration')({
  component: ConfigurationPage,
})

// Sends a message to the administrator's own address: the one recipient the
// app can be sure they may write to, and the one they can check.
function MailTestButton() {
  const { session } = useAuth()
  const send = useMutation({
    mutationFn: api.admin.sendTestMail,
    onSuccess: (res) => toast.success(`Test message sent to ${res.sentTo}`),
    onError: (error: Error) => toast.error(error.message),
  })
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-4">
      <p className="text-xs text-muted-foreground">
        {session?.mail
          ? <>Sends a test message to {session.mail}.</>
          : 'Your account has no mail address to send a test message to.'}
      </p>
      <Button size="sm" variant="outline" disabled={!session?.mail || send.isPending} onClick={() => send.mutate()}>
        {send.isPending ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : <Send className="h-4 w-4 mr-1" />}
        Send test message
      </Button>
    </div>
  )
}

function ConfigurationPage() {
  const { hasPermission } = useAuth()
  const { data: config, isLoading, error } = useQuery({
    queryKey: ['admin', 'config'],
    queryFn: ({ signal }) => api.admin.getConfig(signal),
    enabled: hasPermission('settings:read'),
  })

  return (
    <div className="space-y-6">
      <AdminPageHeader
        title="Configuration"
        description="The settings this process started with, and where each came from. Read-only: they change through the environment."
      />
      {isLoading ? (
        <DetailSkeleton cards={4} />
      ) : error ? (
        <Callout variant="error">Failed to load configuration: {error.message}</Callout>
      ) : (
        <div className="grid gap-6 md:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Server className="h-5 w-5" />
                Server
              </CardTitle>
              <CardDescription>HTTP server configuration</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <ConfigField
                label="Host"
                config={config!.server.host}
                description="Bind address for the HTTP server"
              />
              <ConfigField
                label="Port"
                config={config!.server.port}
                description="Port number for the HTTP server"
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="h-5 w-5" />
                Database
              </CardTitle>
              <CardDescription>PostgreSQL: audit log, sessions and task history</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <ConfigField
                label="Connection URL"
                config={config!.database.url}
                description="PostgreSQL connection string (password masked)"
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Key className="h-5 w-5" />
                LDAP
              </CardTitle>
              <CardDescription>LDAP directory connection settings</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <ConfigField
                label="Server URL"
                config={config!.ldap.url}
                description="LDAP server URL"
              />
              <ConfigField
                label="Base DN"
                config={config!.ldap.baseDn}
                description="Base Distinguished Name"
              />
              <ConfigField
                label="Bind DN"
                config={config!.ldap.bindDn}
                description="DN used for binding to LDAP"
              />
              <div className="grid gap-4 sm:grid-cols-2">
                <ConfigField
                  label="Users OU"
                  config={config!.ldap.userOu}
                  description="Organizational Unit for users"
                />
                <ConfigField
                  label="Groups OU"
                  config={config!.ldap.groupOu}
                  description="Organizational Unit for groups"
                />
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <ConfigField
                  label="Sudoers OU"
                  config={config!.ldap.sudoersOu}
                  description="Organizational Unit for sudo roles"
                />
                <ConfigField
                  label="Password Policies OU"
                  config={config!.ldap.ppolicyOu}
                  description="Organizational Unit for password policies"
                />
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <ConfigField
                  label="Netgroups OU"
                  config={config!.ldap.netgroupOu}
                  description="Organizational Unit for netgroups"
                />
                <ConfigField
                  label="Services OU"
                  config={config!.ldap.serviceOus}
                  description="Organizational Units for service accounts. Empty: the services module is off."
                />
                <ConfigField
                  label="Hosts OU"
                  config={config!.ldap.hostOus}
                  description="Organizational Units for hosts. Empty: the hosts module is off."
                />
              </div>
              <ConfigField
                label="Default Policy DN"
                config={config!.ldap.defaultPolicyDn}
                description="The policy in olcPPolicyDefault, which applies to entries with no pwdPolicySubentry. Not readable from cn=config, so it has to be declared here — without it a ppolicy lockout cannot be told from one that has already expired."
              />
              <ConfigField
                label="Samba Domain SID"
                config={config!.ldap.sambaDomainSid}
                description="The domain new Samba accounts are numbered under. Empty: read from the directory's sambaDomain entry, when there is exactly one."
              />
              <div className="grid gap-4 sm:grid-cols-2">
                <ConfigField
                  label="Min UID"
                  config={config!.ldap.minUid}
                  description="Minimum UID for new users"
                />
                <ConfigField
                  label="Min GID"
                  config={config!.ldap.minGid}
                  description="Minimum GID for new groups"
                />
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <ConfigField
                  label="TLS Mode"
                  config={config!.ldap.tlsMode}
                  description="none, ssl, or starttls"
                />
                <ConfigField
                  label="TLS Skip Verify"
                  config={config!.ldap.tlsSkipVerify}
                  description="Skip certificate verification"
                />
              </div>
              <ConfigField
                label="TLS CA File"
                config={config!.ldap.tlsCaFile}
                description="PEM bundle the directory's certificate is checked against, instead of the system CAs"
              />
              <div className="grid gap-4 sm:grid-cols-2">
                <ConfigField
                  label="TLS Client Certificate"
                  config={config!.ldap.tlsCertFile}
                  description="Presented to a directory that requires one"
                />
                <ConfigField
                  label="TLS Client Key"
                  config={config!.ldap.tlsKeyFile}
                  description="Private key of the client certificate"
                />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Clock className="h-5 w-5" />
                Session
              </CardTitle>
              <CardDescription>Session management settings</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <ConfigField
                label="Session TTL"
                config={config!.session.ttl}
                description="Session time-to-live duration"
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Building className="h-5 w-5" />
                Application
              </CardTitle>
              <CardDescription>Application-specific settings</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <ConfigField
                label="Admin Group"
                config={config!.app.adminGroup}
                description="LDAP group that grants admin privileges"
              />
              <ConfigField
                label="Organization"
                config={config!.app.organization}
                description="Organization name for emails"
              />
              <ConfigField
                label="Public URL"
                config={config!.app.publicUrl}
                description="Public URL for password reset links"
              />
              <ConfigField
                label="Modules"
                config={config!.app.modules}
                description="Enabled high-level modules (tabs)"
              />
              <ConfigField
                label="Users Objects"
                config={config!.app.usersObjects}
                description="LDAP objectClasses for users"
              />
              <ConfigField
                label="Default Classes of New Users"
                config={config!.app.usersDefaultObjects}
                description="objectClasses ticked when creating a user"
              />
              <ConfigField
                label="Groups Objects"
                config={config!.app.groupsObjects}
                description="LDAP objectClasses for groups"
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Mail className="h-5 w-5" />
                Mail
              </CardTitle>
              <CardDescription>SMTP server configuration</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-3">
                <ConfigField
                  label="Host"
                  config={config!.mail.host}
                  description="SMTP server hostname"
                />
                <ConfigField
                  label="Port"
                  config={config!.mail.port}
                  description="SMTP server port"
                />
                <ConfigField
                  label="SSL Mode"
                  config={config!.mail.ssl}
                  description="none, starttls, or ssl"
                />
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <ConfigField
                  label="User"
                  config={config!.mail.user}
                  description="SMTP username"
                />
                <ConfigField
                  label="Password"
                  config={config!.mail.password}
                  description="SMTP password (masked)"
                />
              </div>
              <ConfigField
                label="From Address"
                config={config!.mail.from}
                description="Sender email address"
              />
              <MailTestButton />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <KeyRound className="h-5 w-5" />
                Single sign-on
              </CardTitle>
              <CardDescription>
                {config!.oidc.enabled
                  ? 'OpenID Connect provider. It says who signs in; the directory still decides whether they may, and with which role.'
                  : 'Off. Set OIDC_ISSUER_URL, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET to sign in through an OpenID Connect provider.'}
              </CardDescription>
            </CardHeader>
            {config!.oidc.enabled && (
              <CardContent className="space-y-4">
                <ConfigField
                  label="Issuer"
                  config={config!.oidc.issuerUrl}
                  description="Discovery document at /.well-known/openid-configuration"
                />
                <div className="grid gap-4 sm:grid-cols-2">
                  <ConfigField label="Client ID" config={config!.oidc.clientId} description="Registered at the provider" />
                  <ConfigField label="Client secret" config={config!.oidc.clientSecret} description="Masked" />
                </div>
                <ConfigField
                  label="Redirect URL"
                  config={config!.oidc.redirectUrl}
                  description="The callback to register at the provider"
                />
                <div className="grid gap-4 sm:grid-cols-2">
                  <ConfigField label="Claim" config={config!.oidc.claim} description="Claim holding the login" />
                  <ConfigField
                    label="LDAP attribute"
                    config={config!.oidc.ldapAttribute}
                    description="Must equal the claim on exactly one user"
                  />
                </div>
                <div className="grid gap-4 sm:grid-cols-2">
                  <ConfigField label="Scopes" config={config!.oidc.scopes} description="Requested from the provider" />
                  <ConfigField
                    label="Password sign-in"
                    config={config!.oidc.passwordLogin}
                    description="Whether the password form stays alongside"
                  />
                </div>
              </CardContent>
            )}
          </Card>
        </div>
      )}
    </div>
  )
}
