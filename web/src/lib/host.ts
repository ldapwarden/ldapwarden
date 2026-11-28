// What the host form accepts as an address. The server checks it again with a
// real parser (net.ParseIP); this only spares the round trip for a typo.
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
const IPV6 = /^[0-9a-fA-F:.]+$/

export function validateIP(value: string): string | null {
  if (IPV4.test(value)) return null
  if (value.includes(':') && IPV6.test(value)) return null
  return `“${value}” is not an IPv4 or IPv6 address`
}

// A host name as the server accepts it for the RDN.
export const HOST_NAME_PATTERN = /^[a-zA-Z0-9._-]+$/
