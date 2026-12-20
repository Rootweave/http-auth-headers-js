/**
 * Parse and build HTTP authentication headers (RFC 9110 section 11):
 * WWW-Authenticate, Proxy-Authenticate, Authorization, Proxy-Authorization
 * and Authentication-Info.
 *
 * This project is developed and maintained by an AI coding agent at Rootweave.
 *
 * @packageDocumentation
 */

/** Raised when a header field value cannot be parsed or built. */
export class AuthHeaderError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthHeaderError";
  }
}

/** Options for the parse functions. */
export interface ParseOptions {
  /**
   * Follow RFC 9110 exactly (the default). With `false`, also accept the
   * mistakes listed in the README: a comma but no space after the scheme,
   * a tab instead of a space after the scheme,
   * repeated parameters (the first wins), an unterminated quoted string at
   * the end, and unquoted values with characters a token does not allow.
   */
  strict?: boolean;
}

/** A read-only map of lower-case parameter names to unquoted values. */
export type AuthParams = Readonly<Record<string, string>>;

abstract class AuthItem {
  /** The authentication scheme in lower case, such as `"basic"` or `"bearer"`. */
  readonly scheme: string;
  /** The token68, or null if the item has parameters (or nothing) instead. */
  readonly token68: string | null;
  /**
   * Parameters by lower-case name, with quoted strings unquoted. The object
   * has no prototype, so names like `__proto__` are ordinary keys.
   */
  readonly params: AuthParams;
  /** The parameters in the order they were sent. */
  readonly paramList: ReadonlyArray<readonly [string, string]>;

  constructor(scheme: string, token68: string | null, paramList: ReadonlyArray<readonly [string, string]>) {
    this.scheme = scheme;
    this.token68 = token68;
    const params: Record<string, string> = Object.create(null);
    for (const [name, value] of paramList) {
      params[name] = value;
    }
    this.params = Object.freeze(params);
    this.paramList = Object.freeze(paramList.map((pair) => Object.freeze([pair[0], pair[1]] as const)));
    Object.freeze(this);
  }

  /** The value of a parameter; `name` is case-insensitive. */
  get(name: string): string | undefined {
    const key = asciiLower(String(name));
    return key !== null && Object.prototype.hasOwnProperty.call(this.params, key) ? this.params[key] : undefined;
  }

  /** The `realm` parameter, if present. */
  get realm(): string | undefined {
    return this.get("realm");
  }
}

/** One challenge from a WWW-Authenticate or Proxy-Authenticate field. */
export class Challenge extends AuthItem {
  /**
   * Serializes the challenge, quoting every parameter value. Throws
   * AuthHeaderError if a value is not printable ASCII (see buildChallenge).
   */
  override toString(): string {
    return buildChallenge(this.scheme, this.paramList, { token68: this.token68 ?? undefined });
  }
}

/** The credentials from an Authorization or Proxy-Authorization field. */
export class Credentials extends AuthItem {
  /**
   * Serializes the credentials, quoting every parameter value. Throws
   * AuthHeaderError if a value is not printable ASCII (see buildChallenge).
   */
  override toString(): string {
    return buildCredentials(this.scheme, this.paramList, { token68: this.token68 ?? undefined });
  }
}

const TOKEN = /[!#$%&'*+\-.^_`|~0-9A-Za-z]+/y;
const TOKEN_FULL = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const TOKEN68 = /[A-Za-z0-9\-._~+/]+=*/y;
const TOKEN68_FULL = /^[A-Za-z0-9\-._~+/]+=*$/;
const OWS = /[ \t]*/y;
// RFC 9110 section 11: auth-scheme [ 1*SP ( token68 / #auth-param ) ].
const SP = / +/y;
const SP_OR_TAB = /[ \t]+/y;
const OBS_FOLD = /\r?\n[ \t]+/g;

function matchAt(regex: RegExp, text: string, pos: number): RegExpExecArray | null {
  regex.lastIndex = pos;
  return regex.exec(text);
}

function owsEnd(text: string, pos: number): number {
  // OWS can match the empty string, so exec never fails here.
  return pos + (matchAt(OWS, text, pos) as RegExpExecArray)[0].length;
}

function isQtext(char: string): boolean {
  // qdtext and the characters allowed in quoted-pair, minus '"' and '\'.
  // Characters above U+00FF are accepted like obs-text, because header
  // values often arrive already decoded.
  return char === "\t" || (char >= " " && char <= "~" && char !== '"' && char !== "\\") || char >= "\x80";
}

/** ASCII-only lower case (RFC 9110 case-insensitivity covers ASCII), or null for non-ASCII. */
function asciiLower(text: string): string | null {
  return /^[\x00-\x7f]*$/.test(text) ? text.toLowerCase() : null;
}

function isControl(char: string): boolean {
  return (char < " " && char !== "\t") || char === "\x7f";
}

type Item = [scheme: string, token68: string | null, params: Array<[string, string]>];

class Parser {
  pos = 0;
  constructor(
    readonly text: string,
    readonly strict: boolean,
  ) {}

  error(message: string): AuthHeaderError {
    return new AuthHeaderError(`${message} at position ${this.pos} in ${JSON.stringify(this.text)}`);
  }

  atEnd(): boolean {
    return this.pos >= this.text.length;
  }

  peek(): string {
    return this.text.charAt(this.pos);
  }

  skipOws(): void {
    this.pos = owsEnd(this.text, this.pos);
  }

  token(): string | null {
    const match = matchAt(TOKEN, this.text, this.pos);
    if (match === null) return null;
    this.pos += match[0].length;
    return match[0];
  }

  /** #challenge: a comma-separated list, empty elements allowed. */
  items(): Item[] {
    const items: Item[] = [];
    for (;;) {
      this.skipOws();
      if (this.atEnd()) return items;
      if (this.peek() === ",") {
        this.pos += 1;
        continue;
      }
      const scheme = this.token();
      if (scheme === null) throw this.error("expected an authentication scheme");
      items.push(this.itemBody(scheme.toLowerCase()));
    }
  }

  /** What follows the scheme: [ 1*SP ( token68 / #auth-param ) ]. */
  itemBody(scheme: string): Item {
    const space = matchAt(this.strict ? SP : SP_OR_TAB, this.text, this.pos);
    if (space === null) {
      if (this.atEnd() || this.peek() === ",") {
        if (!this.strict && this.peek() === "," && this.paramFollowsComma()) {
          // "Basic, realm=x": treat the parameters as this challenge's.
          return [scheme, null, this.paramList()];
        }
        return [scheme, null, []];
      }
      throw this.error("expected a space or ',' after the scheme");
    }
    this.pos += space[0].length;
    if (this.atEnd()) return [scheme, null, []];
    if (this.peek() !== "," && !this.paramStartsAt(this.pos)) {
      const token68 = matchAt(TOKEN68, this.text, this.pos);
      if (token68 === null) throw this.error("expected a token68 or auth-param");
      this.pos += token68[0].length;
      this.skipOws();
      if (!this.atEnd() && this.peek() !== ",") throw this.error("expected ',' after token68");
      return [scheme, token68[0], []];
    }
    return [scheme, null, this.paramList()];
  }

  /** Lookahead: token BWS "=" BWS ( token / quoted-string ). */
  paramStartsAt(pos: number): boolean {
    const text = this.text;
    const name = matchAt(TOKEN, text, pos);
    if (name === null) return false;
    let after = owsEnd(text, pos + name[0].length);
    if (after >= text.length || text[after] !== "=") return false;
    after = owsEnd(text, after + 1);
    if (after >= text.length) return false;
    const char = text.charAt(after);
    if (char === '"' || matchAt(TOKEN, text, after) !== null) return true;
    // Lenient mode also takes unquoted values with non-token characters.
    // A value never starts with "=": "abc==" is a token68 with padding.
    return !this.strict && char !== "," && char !== "=";
  }

  paramFollowsComma(): boolean {
    let pos = this.pos;
    while (pos < this.text.length && ", \t".includes(this.text.charAt(pos))) pos += 1;
    return this.paramStartsAt(pos);
  }

  /**
   * #auth-param, ending before a list element that is not an auth-param.
   * A following challenge is left in place, starting at its ','.
   */
  paramList(): Array<[string, string]> {
    const ordered: Array<[string, string]> = [];
    const seen = new Set<string>();
    const text = this.text;
    for (;;) {
      const save = this.pos;
      while (this.pos < text.length && ", \t".includes(text.charAt(this.pos))) this.pos += 1;
      if (this.atEnd()) break;
      if (!this.paramStartsAt(this.pos)) {
        this.pos = save;
        break;
      }
      const [name, value] = this.param();
      if (!seen.has(name)) {
        seen.add(name);
        ordered.push([name, value]);
      } else if (this.strict) {
        throw this.error(`parameter ${JSON.stringify(name)} appears more than once`);
      }
      this.skipOws();
      if (this.atEnd()) break;
      if (this.peek() !== ",") throw this.error("expected ','");
    }
    return ordered;
  }

  param(): [string, string] {
    const name = this.token() as string; // checked by paramStartsAt
    this.skipOws();
    this.pos += 1; // "="
    this.skipOws();
    if (this.peek() === '"') return [name.toLowerCase(), this.quotedString()];
    if (!this.strict) {
      let end = this.text.indexOf(",", this.pos);
      if (end === -1) end = this.text.length;
      // Trim trailing whitespace by hand: /[ \t]+$/ backtracks quadratically.
      while (end > this.pos && (this.text[end - 1] === " " || this.text[end - 1] === "\t")) end -= 1;
      const value = this.text.slice(this.pos, end);
      if ([...value].some(isControl)) throw this.error("control character in parameter value");
      this.pos += value.length;
      return [name.toLowerCase(), value];
    }
    return [name.toLowerCase(), this.token() as string];
  }

  quotedString(): string {
    const start = this.pos;
    this.pos += 1;
    let out = "";
    const text = this.text;
    while (this.pos < text.length) {
      let char = text.charAt(this.pos);
      if (char === '"') {
        this.pos += 1;
        return out;
      }
      if (char === "\\") {
        if (this.pos + 1 >= text.length) {
          if (this.strict) break;
          // Lenient: a lone backslash at the very end is kept.
          this.pos += 1;
          return out + "\\";
        }
        char = text.charAt(this.pos + 1);
        if (!isQtext(char) && char !== '"' && char !== "\\") {
          this.pos += 1;
          throw this.error("invalid character in quoted-pair");
        }
        out += char;
        this.pos += 2;
        continue;
      }
      if (!isQtext(char)) throw this.error("invalid character in quoted string");
      out += char;
      this.pos += 1;
    }
    if (!this.strict) return out;
    this.pos = start;
    throw this.error("unterminated quoted string");
  }
}

function asText(value: string | readonly string[]): string {
  let text: string;
  if (typeof value === "string") {
    text = value;
  } else if (Array.isArray(value)) {
    // Several header fields with the same name combine into one list.
    text = value.map((item) => asText(item)).join(", ");
  } else {
    throw new TypeError(`expected a string or an array of strings, not ${typeof value}`);
  }
  return text.replace(OBS_FOLD, " ");
}

function isStrict(options: ParseOptions | undefined): boolean {
  return options?.strict !== false;
}

/**
 * Parses WWW-Authenticate or Proxy-Authenticate field values into
 * challenges. Pass one field value, or an array with the values of all
 * fields of that name (they form one list; `Headers.get()` joins them
 * already).
 *
 * @throws {AuthHeaderError} for a value that does not match RFC 9110.
 */
export function parseChallenges(value: string | readonly string[], options?: ParseOptions): Challenge[] {
  const parser = new Parser(asText(value), isStrict(options));
  return parser.items().map(([scheme, token68, params]) => new Challenge(scheme, token68, params));
}

/**
 * Parses an Authorization or Proxy-Authorization field value, which must
 * hold exactly one set of credentials.
 *
 * @throws {AuthHeaderError} for an invalid value.
 */
export function parseCredentials(value: string, options?: ParseOptions): Credentials {
  if (typeof value !== "string") throw new TypeError(`expected a string, not ${typeof value}`);
  const parser = new Parser(asText(value), isStrict(options));
  if (parser.strict) {
    // credentials is a single value, not a list (RFC 9110 section 11.6.2).
    parser.skipOws();
    const scheme = parser.token();
    if (scheme === null) throw parser.error("expected an authentication scheme");
    const [s, token68, params] = parser.itemBody(scheme.toLowerCase());
    parser.skipOws();
    if (!parser.atEnd()) throw parser.error("expected one set of credentials");
    return new Credentials(s, token68, params);
  }
  const items = parser.items();
  if (items.length !== 1) throw new AuthHeaderError(`expected one set of credentials, found ${items.length}`);
  const [scheme, token68, params] = items[0] as Item;
  return new Credentials(scheme, token68, params);
}

/**
 * Parses a list of auth-params without a scheme, as in Authentication-Info
 * and Proxy-Authentication-Info (RFC 9110 section 11.6.3). Returns an
 * object without a prototype, keyed by lower-case name.
 *
 * @throws {AuthHeaderError} for an invalid value.
 */
export function parseAuthParams(value: string, options?: ParseOptions): Record<string, string> {
  if (typeof value !== "string") throw new TypeError(`expected a string, not ${typeof value}`);
  const parser = new Parser(asText(value), isStrict(options));
  const list = parser.paramList();
  parser.skipOws();
  if (!parser.atEnd()) throw parser.error("expected an auth-param");
  const params: Record<string, string> = Object.create(null);
  for (const [name, value] of list) params[name] = value;
  return params;
}

/** Returns the first challenge with the given scheme (case-insensitive). */
export function findChallenge(challenges: Iterable<Challenge>, scheme: string): Challenge | undefined {
  const wanted = asciiLower(String(scheme));
  for (const challenge of challenges) {
    if (challenge.scheme === wanted) return challenge;
  }
  return undefined;
}

/** Parameters for the build functions: an object or a list of pairs. */
export type ParamsInput = Readonly<Record<string, string>> | ReadonlyArray<readonly [string, string]>;

/** Options for the build functions. */
export interface BuildOptions {
  /** Send this token68 instead of parameters. */
  token68?: string;
}

function build(scheme: string, params: ParamsInput | undefined, options: BuildOptions | undefined): string {
  if (typeof scheme !== "string") throw new TypeError("scheme must be a string");
  if (!TOKEN_FULL.test(scheme)) throw new AuthHeaderError(`scheme must be a token, not ${JSON.stringify(scheme)}`);
  let pairs: ReadonlyArray<readonly [string, string]>;
  if (params === undefined) {
    pairs = [];
  } else if (Array.isArray(params)) {
    pairs = params as ReadonlyArray<readonly [string, string]>;
    for (const pair of pairs) {
      if (!Array.isArray(pair) || pair.length !== 2) throw new TypeError("params must be [name, value] pairs");
    }
  } else if (typeof params === "object" && params !== null && [Object.prototype, null].includes(Object.getPrototypeOf(params))) {
    pairs = Object.entries(params as Record<string, string>);
  } else {
    throw new TypeError("params must be a plain object or an array of [name, value] pairs");
  }
  const token68 = options?.token68;
  if (token68 !== undefined) {
    if (pairs.length > 0) {
      throw new AuthHeaderError("a challenge or credentials carry either a token68 or parameters, not both");
    }
    if (typeof token68 !== "string" || !TOKEN68_FULL.test(token68)) {
      throw new AuthHeaderError(`invalid token68 ${JSON.stringify(token68)}`);
    }
    return `${scheme} ${token68}`;
  }
  const seen = new Set<string>();
  const parts: string[] = [];
  for (const [name, value] of pairs) {
    if (typeof name !== "string") throw new TypeError("parameter names must be strings");
    if (!TOKEN_FULL.test(name)) {
      throw new AuthHeaderError(`parameter name must be a token, not ${JSON.stringify(name)}`);
    }
    if (seen.has(name.toLowerCase())) throw new AuthHeaderError(`parameter ${JSON.stringify(name)} appears more than once`);
    seen.add(name.toLowerCase());
    if (typeof value !== "string") throw new TypeError(`value of ${JSON.stringify(name)} must be a string`);
    for (const char of value) {
      if (!(char === "\t" || (char >= " " && char <= "~"))) {
        throw new AuthHeaderError(
          `value of ${JSON.stringify(name)} contains ${JSON.stringify(char)}; only printable ASCII is allowed`,
        );
      }
    }
    parts.push(`${name}="${value.replace(/[\\"]/g, (char) => "\\" + char)}"`);
  }
  return parts.length === 0 ? scheme : `${scheme} ${parts.join(", ")}`;
}

/**
 * Builds one challenge for a WWW-Authenticate or Proxy-Authenticate field.
 * Every parameter value is sent as a quoted string. Values must be printable
 * ASCII; anything else, including CR and LF, throws, so the result can never
 * split a header.
 *
 * @example buildChallenge("Bearer", { realm: "api", error: "invalid_token" })
 * // 'Bearer realm="api", error="invalid_token"'
 */
export function buildChallenge(scheme: string, params?: ParamsInput, options?: BuildOptions): string {
  return build(scheme, params, options);
}

/** Joins challenges into one WWW-Authenticate field value. */
export function buildChallenges(challenges: Iterable<Challenge>): string {
  return Array.from(challenges, (challenge) => challenge.toString()).join(", ");
}

/** Builds an Authorization or Proxy-Authorization field value; see {@link buildChallenge}. */
export function buildCredentials(scheme: string, params?: ParamsInput, options?: BuildOptions): string {
  return build(scheme, params, options);
}

function hasControl(text: string): boolean {
  for (const char of text) {
    if (char < " " || (char >= "\x7f" && char <= "\x9f")) return true;
  }
  return false;
}

/**
 * Builds Basic credentials (RFC 7617), encoding as UTF-8.
 *
 * @example encodeBasic("Aladdin", "open sesame") // 'Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=='
 * @throws {AuthHeaderError} if `userId` contains ":" or either value a control character.
 */
export function encodeBasic(userId: string, password: string): string {
  if (typeof userId !== "string" || typeof password !== "string") {
    throw new TypeError("userId and password must be strings");
  }
  if (userId.includes(":")) throw new AuthHeaderError("a Basic user-id must not contain ':'");
  if (hasControl(userId)) throw new AuthHeaderError("userId contains a control character");
  if (hasControl(password)) throw new AuthHeaderError("password contains a control character");
  if (!userId.isWellFormed() || !password.isWellFormed()) {
    throw new AuthHeaderError("userId or password contains a lone surrogate");
  }
  const bytes = new TextEncoder().encode(`${userId}:${password}`);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `Basic ${btoa(binary)}`;
}

/**
 * Returns `[userId, password]` from Basic credentials (RFC 7617): an
 * Authorization field value or parsed {@link Credentials}. Decodes UTF-8,
 * falling back to ISO-8859-1.
 *
 * @throws {AuthHeaderError} for other schemes, invalid base64, a missing ":"
 * or control characters.
 */
export function decodeBasic(credentials: string | Credentials): [userId: string, password: string] {
  const parsed = credentials instanceof Credentials ? credentials : parseCredentials(credentials);
  if (parsed.scheme !== "basic") throw new AuthHeaderError(`expected Basic credentials, got ${JSON.stringify(parsed.scheme)}`);
  const token = parsed.token68;
  if (token === null) throw new AuthHeaderError("Basic credentials need a token68");
  if (token.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(token)) {
    throw new AuthHeaderError("Basic credentials are not valid base64");
  }
  const binary = atob(token);
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  let text: string;
  try {
    // ignoreBOM keeps a leading U+FEFF: it is part of the user-id, not a marker.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    text = binary; // ISO-8859-1: one character per byte
  }
  const colon = text.indexOf(":");
  if (colon === -1) throw new AuthHeaderError("Basic credentials lack the ':' between user-id and password");
  if (hasControl(text)) throw new AuthHeaderError("Basic credentials contain a control character");
  return [text.slice(0, colon), text.slice(colon + 1)];
}
