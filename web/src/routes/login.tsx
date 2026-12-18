import { createFileRoute, useRouter } from '@tanstack/react-router'
import { useState, useEffect } from 'react'
import { useQuery } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'
import { useAuth } from '@/lib/auth'
import { api } from '@/lib/api'
import { ssoErrorMessage, ssoLoginHref } from '@/lib/sso'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { PasswordInput } from '@/components/ui/password-input'
import { Label } from '@/components/ui/label'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Callout } from '@/components/ui/callout'
import { Skeleton } from '@/components/ui/skeleton'

export const Route = createFileRoute('/login')({
  validateSearch: (
    search: Record<string, unknown>,
  ): { redirect?: string; reason?: 'expired'; sso_error?: string; local?: true } => ({
    redirect: typeof search.redirect === 'string' ? search.redirect : undefined,
    reason: search.reason === 'expired' ? 'expired' : undefined,
    // Set by the server when single sign-on fails; see lib/sso.ts.
    sso_error: typeof search.sso_error === 'string' ? search.sso_error : undefined,
    // When single sign-on is offered, the password form stays folded until
    // asked for. In the URL so /login?local=true can be bookmarked as the way
    // in for when the identity provider is down.
    local: search.local === true || search.local === 'true' ? true : undefined,
  }),
  component: LoginPage,
})

// safeRedirect guards against open-redirect: only same-origin absolute paths
// ("/users", "/groups/…") are honoured, never "//evil.com" or "https://…".
function safeRedirect(target: string | undefined): string {
  if (target && target.startsWith('/') && !target.startsWith('//')) {
    return target
  }
  return '/'
}

function LoginPage() {
  const { login, isAuthenticated } = useAuth()
  const router = useRouter()
  const { redirect, reason, sso_error: ssoError, local } = Route.useSearch()
  // Which ways in this deployment offers. Until it answers — or if it cannot —
  // the password form shows, as it always has.
  const { data: methods, isPending: methodsPending } = useQuery({
    queryKey: ['auth-methods'],
    queryFn: ({ signal }) => api.auth.methods(signal),
    staleTime: Infinity,
    retry: false,
  })
  const passwordAllowed = methods?.password ?? true
  const sso = methods?.oidc
  // With single sign-on on offer it is the way in, and a directory password the
  // exception: the form unfolds on request.
  const showPasswordForm = passwordAllowed && (!sso || local === true)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [isLoading, setIsLoading] = useState(false)

  useEffect(() => {
    if (isAuthenticated) {
      router.navigate({ to: safeRedirect(redirect) })
    }
  }, [isAuthenticated, redirect, router])

  if (isAuthenticated) {
    return null
  }

  const unfoldPasswordForm = () => {
    router.navigate({ to: '/login', search: (prev) => ({ ...prev, local: true }), replace: true })
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setIsLoading(true)

    try {
      await login(username, password)
      // Navigation is handled by the useEffect when isAuthenticated changes
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed')
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <div className="relative flex items-center justify-center min-h-screen overflow-hidden bg-[#0a0a1a]">
      {/* Aurora background layers */}
      <div className="absolute inset-0">
        {/* Base gradient */}
        <div className="absolute inset-0 bg-linear-to-b from-[#0a0a1a] via-[#0d1033] to-[#0a0a1a]" />

        {/* Aurora wave 1 */}
        <div
          className="absolute inset-0 opacity-60"
          style={{
            background: 'radial-gradient(ellipse 80% 50% at 50% 20%, #1247db 0%, transparent 50%)',
            animation: 'aurora1 8s ease-in-out infinite',
          }}
        />

        {/* Aurora wave 2 */}
        <div
          className="absolute inset-0 opacity-50"
          style={{
            background: 'radial-gradient(ellipse 60% 40% at 30% 30%, #36aaf5 0%, transparent 50%)',
            animation: 'aurora2 10s ease-in-out infinite',
          }}
        />

        {/* Aurora wave 3 */}
        <div
          className="absolute inset-0 opacity-40"
          style={{
            background: 'radial-gradient(ellipse 70% 35% at 70% 25%, #0ea5e9 0%, transparent 50%)',
            animation: 'aurora3 12s ease-in-out infinite',
          }}
        />

        {/* Aurora wave 4 - accent */}
        <div
          className="absolute inset-0 opacity-30"
          style={{
            background: 'radial-gradient(ellipse 50% 30% at 60% 40%, #6366f1 0%, transparent 50%)',
            animation: 'aurora4 9s ease-in-out infinite',
          }}
        />

        {/* Subtle stars/particles */}
        <div className="absolute inset-0 opacity-40" style={{
          backgroundImage: `radial-gradient(1px 1px at 20px 30px, white, transparent),
                           radial-gradient(1px 1px at 40px 70px, rgba(255,255,255,0.8), transparent),
                           radial-gradient(1px 1px at 50px 160px, rgba(255,255,255,0.6), transparent),
                           radial-gradient(1px 1px at 90px 40px, white, transparent),
                           radial-gradient(1px 1px at 130px 80px, rgba(255,255,255,0.7), transparent),
                           radial-gradient(1px 1px at 160px 120px, white, transparent)`,
          backgroundSize: '200px 200px',
        }} />
      </div>

      {/* CSS Animations */}
      <style>{`
        @keyframes aurora1 {
          0%, 100% { transform: translateY(0) translateX(0) scale(1); opacity: 0.6; }
          25% { transform: translateY(-5%) translateX(5%) scale(1.1); opacity: 0.7; }
          50% { transform: translateY(-10%) translateX(-5%) scale(1); opacity: 0.5; }
          75% { transform: translateY(-5%) translateX(-10%) scale(1.05); opacity: 0.65; }
        }
        @keyframes aurora2 {
          0%, 100% { transform: translateY(0) translateX(0) scale(1); opacity: 0.5; }
          33% { transform: translateY(-8%) translateX(10%) scale(1.15); opacity: 0.6; }
          66% { transform: translateY(-3%) translateX(-8%) scale(0.95); opacity: 0.45; }
        }
        @keyframes aurora3 {
          0%, 100% { transform: translateY(0) translateX(0) scale(1); opacity: 0.4; }
          50% { transform: translateY(-12%) translateX(-15%) scale(1.2); opacity: 0.55; }
        }
        @keyframes aurora4 {
          0%, 100% { transform: translateY(0) translateX(0) scale(1); opacity: 0.3; }
          40% { transform: translateY(-6%) translateX(12%) scale(1.1); opacity: 0.4; }
          80% { transform: translateY(-3%) translateX(-6%) scale(0.9); opacity: 0.25; }
        }
      `}</style>

      {/* Login card */}
      {/* The card is light whatever the theme: it sits on a fixed dark
          gradient. `light` scopes the light tokens to it. Forcing white and
          dark text by hand left everything inside on dark-theme tokens — the
          error and session-expired callouts at about 2:1, and a Sign In button
          as white as the card. */}
      <Card className="light relative z-10 w-full max-w-md mx-4 bg-card/95 text-card-foreground backdrop-blur-xs shadow-2xl">
        <CardHeader className="text-center">
          <div className="flex justify-center mb-2">
            <img src="/ldapwarden-logo.svg" alt="" className="h-20 w-auto" />
          </div>
          <CardTitle className="text-2xl">LDAP Warden</CardTitle>
          <CardDescription>
            {sso || !passwordAllowed ? 'Sign in through your identity provider' : 'Sign in with your LDAP credentials'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {error ? (
              <Callout variant="error">
                {error}
              </Callout>
            ) : ssoError ? (
              <Callout variant="error">
                {ssoErrorMessage(ssoError)}
              </Callout>
            ) : reason === 'expired' ? (
              <Callout variant="warning">
                Your session expired. Sign in to continue{redirect ? ' where you left off' : ''}.
              </Callout>
            ) : null}
            {methodsPending ? (
              // Without this, a deployment with single sign-on would flash the
              // password form for as long as the request takes.
              <Skeleton className="h-10 w-full" />
            ) : (
              <>
                {sso && (
                  <Button asChild size="lg" variant="default" className="w-full">
                    <a href={ssoLoginHref(safeRedirect(redirect))}>
                      <KeyRound className="h-4 w-4 mr-2" aria-hidden="true" />
                      {sso.label}
                    </a>
                  </Button>
                )}
                {sso && passwordAllowed && !showPasswordForm && (
                  <div className="text-center">
                    <button
                      type="button"
                      onClick={unfoldPasswordForm}
                      aria-expanded={false}
                      aria-controls="password-sign-in"
                      className="text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline focus-visible:outline-hidden focus-visible:ring-1 focus-visible:ring-ring rounded-xs"
                    >
                      Sign in with a local account
                    </button>
                  </div>
                )}
                {sso && showPasswordForm && (
                  <div className="flex items-center gap-3 text-xs text-muted-foreground" role="separator">
                    <div className="h-px flex-1 bg-border" />
                    or with a local account
                    <div className="h-px flex-1 bg-border" />
                  </div>
                )}
              </>
            )}
            {!methodsPending && showPasswordForm && (
              <form id="password-sign-in" onSubmit={handleSubmit} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="username">Username or email</Label>
                  <Input
                    id="username"
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="Enter your username or email"
                    autoComplete="username"
                    required
                    autoFocus
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="password">Password</Label>
                  <PasswordInput
                    id="password"
                    value={password}
                    onValueChange={setPassword}
                    placeholder="Enter your password"
                    autoComplete="current-password"
                    required
                  />
                </div>
                <Button type="submit" variant={sso ? 'outline' : 'default'} className="w-full" disabled={isLoading}>
                  {isLoading ? 'Signing in...' : 'Sign In'}
                </Button>
              </form>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
