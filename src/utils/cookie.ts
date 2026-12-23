/**
 * @module
 * Cookie utility.
 */

import { tryDecodeURIComponent } from './url'

export type Cookie = Record<string, string>
export type SignedCookie = Record<string, string | false>

type PartitionedCookieConstraint =
  | { partitioned: true; secure: true }
  | { partitioned?: boolean; secure?: boolean } // reset to default
type SecureCookieConstraint = { secure: true }
type HostCookieConstraint = { secure: true; path: '/'; domain?: undefined }

export type CookieOptions = {
  domain?: string
  expires?: Date
  httpOnly?: boolean
  maxAge?: number
  path?: string
  secure?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None' | 'strict' | 'lax' | 'none'
  partitioned?: boolean
  priority?: 'Low' | 'Medium' | 'High' | 'low' | 'medium' | 'high'
  prefix?: CookiePrefixOptions
} & PartitionedCookieConstraint
export type CookiePrefixOptions = 'host' | 'secure'

export type CookieConstraint<Name> =
  Lowercase<Name & string> extends `__secure-${string}`
    ? CookieOptions & SecureCookieConstraint
    : Lowercase<Name & string> extends `__host-${string}`
      ? CookieOptions & HostCookieConstraint
      : CookieOptions

const algorithm = { name: 'HMAC', hash: 'SHA-256' }
const textEncoder = new TextEncoder()

const getCryptoKey = async (secret: string | BufferSource): Promise<CryptoKey> => {
  const secretBuf = typeof secret === 'string' ? textEncoder.encode(secret) : secret
  return await crypto.subtle.importKey('raw', secretBuf, algorithm, false, ['sign', 'verify'])
}

// 0xFF never appears in UTF-8 (RFC 3629), so a signature made for a plain string, as in v4, never matches.
// A cookie name can not contain "=", so the name and the value can not be confused.
const signedData = (name: string, value: string): Uint8Array<ArrayBuffer> => {
  const encoded = textEncoder.encode(`${name}=${value}`)
  const out = new Uint8Array(encoded.length + 1)
  out[0] = 0xff
  out.set(encoded, 1)
  return out
}

const makeSignature = async (
  name: string,
  value: string,
  secret: string | BufferSource
): Promise<string> => {
  const key = await getCryptoKey(secret)
  const signature = await crypto.subtle.sign(algorithm.name, key, signedData(name, value))
  // the returned base64 encoded signature will always be 44 characters long and end with one or two equal signs
  return btoa(String.fromCharCode(...new Uint8Array(signature)))
}

const verifySignature = async (
  base64Signature: string,
  name: string,
  value: string,
  secret: CryptoKey
): Promise<boolean> => {
  try {
    const signatureBinStr = atob(base64Signature)
    if (btoa(signatureBinStr) !== base64Signature) {
      return false
    }
    const signature = new Uint8Array(signatureBinStr.length)
    for (let i = 0, len = signatureBinStr.length; i < len; i++) {
      signature[i] = signatureBinStr.charCodeAt(i)
    }
    return await crypto.subtle.verify(algorithm, secret, signature, signedData(name, value))
  } catch {
    return false
  }
}

// all alphanumeric chars and all of _!#$%&'*.^`|~+-
// (see: https://datatracker.ietf.org/doc/html/rfc6265#section-4.1.1)
// used only when producing cookies via serialize(); parsing uses the relaxed check below
const validCookieNameRegEx = /^[\w!#$%&'*.^`|~+-]+$/

const invalidAttrRegEx = /[;\r\n]/

const assertValidAttr = (key: string, val: string | undefined): void => {
  if (val && invalidAttrRegEx.test(val)) {
    throw new Error(`${key} must not contain ";", "\\r", or "\\n"`)
  }
}

const trimStart = (s: string, start: number, end: number): number => {
  while (start < end) {
    const c = s.charCodeAt(start)
    if (c !== 0x20 && c !== 0x09) {
      break
    }
    start++
  }
  return start
}

const trimEnd = (s: string, start: number, end: number): number => {
  while (end > start) {
    const c = s.charCodeAt(end - 1)
    if (c !== 0x20 && c !== 0x09) {
      break
    }
    end--
  }
  return end
}

// ASCII min..126 except 34 ("), 59 (;), 92 (\), and for names 61 (=).
// ';' and '=' are already excluded by the indexOf(';') / indexOf('=') pair bounds.
const isValidCookieChars = (s: string, start: number, end: number, min: number): boolean => {
  for (let i = start; i < end; i++) {
    const c = s.charCodeAt(i)
    if (c < min || c > 0x7e || c === 0x22 || c === 0x5c) {
      return false
    }
  }
  return true
}

export const parse = (cookie: string, name?: string): Cookie => {
  if (name && cookie.indexOf(name) === -1) {
    // Fast-path: return immediately if the demanded-key is not in the cookie string
    return {}
  }
  const parsedCookie: Cookie = Object.create(null)
  const len = cookie.length
  let pos = 0
  do {
    let semi = cookie.indexOf(';', pos)
    if (semi === -1) {
      semi = len
    }
    const eq = cookie.indexOf('=', pos)
    let nameStart = pos
    pos = semi + 1
    if (eq === -1 || eq >= semi) {
      continue
    }

    nameStart = trimStart(cookie, nameStart, eq)
    const nameEnd = trimEnd(cookie, nameStart, eq)
    if (
      nameEnd <= nameStart ||
      (name && (nameEnd - nameStart !== name.length || !cookie.startsWith(name, nameStart))) ||
      !isValidCookieChars(cookie, nameStart, nameEnd, 0x21)
    ) {
      continue
    }

    const cookieName = name || cookie.slice(nameStart, nameEnd)
    if (cookieName in parsedCookie) {
      continue
    }

    let valStart = trimStart(cookie, eq + 1, semi)
    let valEnd = trimEnd(cookie, valStart, semi)
    if (
      valEnd - valStart >= 2 &&
      cookie.charCodeAt(valStart) === 0x22 &&
      cookie.charCodeAt(valEnd - 1) === 0x22
    ) {
      valStart++
      valEnd--
    }
    if (isValidCookieChars(cookie, valStart, valEnd, 0x20)) {
      parsedCookie[cookieName] = tryDecodeURIComponent(cookie.slice(valStart, valEnd))
      if (name) {
        // Fast-path: return only the demanded-key immediately. Other keys are not needed.
        break
      }
    }
  } while (pos < len)
  return parsedCookie
}

export const parseSigned = async (
  cookie: string,
  secret: string | BufferSource,
  name?: string
): Promise<SignedCookie> => {
  const parsedCookie: SignedCookie = Object.create(null)
  const secretKey = await getCryptoKey(secret)

  for (const [key, value] of Object.entries(parse(cookie, name))) {
    const signatureStartPos = value.lastIndexOf('.')
    if (signatureStartPos < 0) {
      continue
    }

    const signedValue = value.substring(0, signatureStartPos)
    const signature = value.substring(signatureStartPos + 1)
    if (signature.length !== 44 || !signature.endsWith('=')) {
      continue
    }

    const isVerified = await verifySignature(signature, key, signedValue, secretKey)
    parsedCookie[key] = isVerified ? signedValue : false
  }

  return parsedCookie
}

const _serialize = (name: string, value: string, opt: CookieOptions = {}): string => {
  if (!validCookieNameRegEx.test(name)) {
    throw new Error('Invalid cookie name')
  }

  let cookie = `${name}=${value}`

  if (name.charCodeAt(0) === 95 && name.charCodeAt(1) === 95) {
    if (/^__secure-/i.test(name) && !opt.secure) {
      // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-4.1.3.1
      throw new Error('__Secure- Cookie must have Secure attributes')
    }

    if (/^__host-/i.test(name)) {
      // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-4.1.3.2
      if (!opt.secure) {
        throw new Error('__Host- Cookie must have Secure attributes')
      }

      if (opt.path !== '/') {
        throw new Error('__Host- Cookie must have Path attributes with "/"')
      }

      if (opt.domain) {
        throw new Error('__Host- Cookie must not have Domain attributes')
      }
    }
  }

  assertValidAttr('domain', opt.domain)
  assertValidAttr('path', opt.path)
  assertValidAttr('sameSite', opt.sameSite)
  assertValidAttr('priority', opt.priority)

  if (opt && typeof opt.maxAge === 'number' && opt.maxAge >= 0) {
    if (opt.maxAge > 34560000) {
      // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-5.6.2
      throw new Error(
        'Cookies Max-Age SHOULD NOT be greater than 400 days (34560000 seconds) in duration.'
      )
    }
    cookie += `; Max-Age=${opt.maxAge | 0}`
  }

  if (opt.domain && opt.prefix !== 'host') {
    cookie += `; Domain=${opt.domain}`
  }

  if (opt.path) {
    cookie += `; Path=${opt.path}`
  }

  if (opt.expires) {
    if (opt.expires.getTime() - Date.now() > 34560000_000) {
      // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-5.5
      throw new Error(
        'Cookies Expires SHOULD NOT be greater than 400 days (34560000 seconds) in the future.'
      )
    }
    cookie += `; Expires=${opt.expires.toUTCString()}`
  }

  if (opt.httpOnly) {
    cookie += '; HttpOnly'
  }

  if (opt.secure) {
    cookie += '; Secure'
  }

  if (opt.sameSite) {
    cookie += `; SameSite=${opt.sameSite.charAt(0).toUpperCase() + opt.sameSite.slice(1)}`
  }

  if (opt.priority) {
    cookie += `; Priority=${opt.priority.charAt(0).toUpperCase() + opt.priority.slice(1)}`
  }

  if (opt.partitioned) {
    // https://www.ietf.org/archive/id/draft-cutler-httpbis-partitioned-cookies-01.html#section-2.1
    if (!opt.secure) {
      throw new Error('Partitioned Cookie must have Secure attributes')
    }
    cookie += '; Partitioned'
  }

  return cookie
}

export const serialize = <Name extends string>(
  name: Name,
  value: string,
  opt?: CookieConstraint<Name>
): string => {
  value = encodeURIComponent(value)
  return _serialize(name, value, opt)
}

export const serializeSigned = async (
  name: string,
  value: string,
  secret: string | BufferSource,
  opt: CookieOptions = {}
): Promise<string> => {
  const signature = await makeSignature(name, value, secret)
  value = `${value}.${signature}`
  value = encodeURIComponent(value)
  return _serialize(name, value, opt)
}
