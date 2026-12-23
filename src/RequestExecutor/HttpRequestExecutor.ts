import { RequestExecutor } from './RequestExecutor';
import { Response } from './Response';
import { Cert, Request, RequestOptions } from './Request';
import { Helpers, logger } from '../Utils';
import { VirtualScripts } from '../Scripts';
import { Protocol } from './Protocol';
import { RequestExecutorOptions } from './RequestExecutorOptions';
import { CertificatesCache } from './CertificatesCache';
import { CertificatesResolver } from './CertificatesResolver';
import { CurlSeekResult } from './CurlSeekResult';
import { CurlSeekOrigin } from './CurlSeekOrigin';
import { TargetUrl } from './TargetUrl';
import { CurlErrorMapper } from './CurlErrorMapper';
import { inject, injectable } from 'tsyringe';
import iconv from 'iconv-lite';
import { safeParse } from 'fast-content-type-parse';
import {
  Curl,
  CurlAuth,
  CurlFeature,
  CurlGssApi,
  CurlSslVersion,
  CurlSslVersionMax,
  HeaderInfo,
  Multi
} from '@brightsec/node-libcurl';

type ScriptEntrypoint = (
  options: RequestOptions
) => Promise<RequestOptions> | RequestOptions;

type ResponseScriptEntrypoint = (options: {
  protocol: string;
  statusCode?: number;
  headers?: Record<string, string | string[]>;
  body?: string;
}) => Promise<Response | void> | Response | void;

@injectable()
export class HttpRequestExecutor implements RequestExecutor {
  // libcurl takes the minimum and the maximum TLS version as one bitmask.
  public static readonly TLS_1_2_AT_MOST: number =
    // eslint-disable-next-line no-bitwise
    CurlSslVersion.TlsV1 | CurlSslVersionMax.TlsV1_2;

  // See request(): one more attempt limited to TLS 1.2 when the target resets
  // the connection before any byte of the response arrived.
  private static readonly RESET_BEFORE_RESPONSE_RETRIES = 1;
  private readonly KEEP_ALIVE_IDLE_TIMEOUT = 60;
  private readonly MAX_HOST_CONNECTIONS = 100;
  private readonly DEFAULT_SCRIPT_ENTRYPOINT = 'handle';
  private readonly RESPONSE_SCRIPT_ENTRYPOINT = 'onResponse';
  private readonly proxyDomains?: RegExp[];
  private readonly proxyDomainsBypass?: RegExp[];
  private readonly kerberosDomains?: RegExp[];
  private readonly sharedMulti = new Multi();

  get protocol(): Protocol {
    return Protocol.HTTP;
  }

  constructor(
    @inject(VirtualScripts) private readonly virtualScripts: VirtualScripts,
    @inject(RequestExecutorOptions)
    private readonly options: RequestExecutorOptions,
    @inject(CertificatesCache)
    private readonly certificatesCache: CertificatesCache,
    @inject(CertificatesResolver)
    private readonly certificatesResolver: CertificatesResolver
  ) {
    if (
      this.options.proxyDomains?.length &&
      this.options.proxyDomainsBypass?.length
    ) {
      throw new Error(
        'cannot use both proxyDomains and proxyDomainsBypass at the same time'
      );
    }

    if (this.options.proxyDomains) {
      this.proxyDomains = this.options.proxyDomains.map((domain) =>
        Helpers.wildcardToRegExp(domain)
      );
    }

    if (this.options.proxyDomainsBypass) {
      this.proxyDomainsBypass = this.options.proxyDomainsBypass.map((domain) =>
        Helpers.wildcardToRegExp(domain)
      );
    }

    if (this.options.kerberos?.enabled && this.options.kerberos.domains) {
      this.kerberosDomains = this.options.kerberos.domains.map((domain) =>
        Helpers.wildcardToRegExp(domain)
      );
    }

    if (this.options.reuseConnection || this.options.kerberos?.enabled) {
      this.sharedMulti.setOpt(
        'MAX_HOST_CONNECTIONS',
        this.MAX_HOST_CONNECTIONS
      );
    }
  }

  public async execute(options: Request): Promise<Response> {
    try {
      if (this.options.headers) {
        options.setHeaders(this.options.headers);
      }

      options = await this.transformScript(options);

      const targetCerts: Cert[] | undefined = this.options.certs
        ? this.certificatesResolver.resolve(options, this.options.certs)
        : undefined;

      if (targetCerts === undefined || targetCerts.length === 0) {
        logger.debug(
          'Executing HTTP request with following params: %j',
          options
        );

        return await this.executeRequest(options);
      }

      return await this.tryRequestWithCertificates(options, targetCerts);
    } catch (err) {
      const { message, errorCode } = this.describeFailure(err);

      logger.error(
        'Error executing request: "%s %s HTTP/1.1"',
        options.method,
        options.url
      );
      logger.error('Cause: %s', message);

      return new Response({
        message,
        errorCode,
        protocol: this.protocol
      });
    }
  }

  private describeFailure(err: unknown): {
    message?: string;
    errorCode?: string;
  } {
    // Virtual scripts can throw any value, not only an Error.
    if (typeof err !== 'object' || err === null) {
      return { message: String(err) };
    }

    const { cause } = err as { cause?: unknown };
    const { message, code, syscall, name } = (
      typeof cause === 'object' && cause !== null ? cause : err
    ) as {
      message?: unknown;
      code?: unknown;
      syscall?: unknown;
      name?: unknown;
    };

    return {
      message: typeof message === 'string' ? message : undefined,
      // The bridges classify failures by string codes only.
      errorCode:
        typeof code === 'number'
          ? CurlErrorMapper.toErrorCode(code)
          : [code, syscall, name].find(
              (value): value is string => typeof value === 'string'
            )
    };
  }

  // A TLS 1.3 server sends its session tickets right after the handshake.
  // A response written before the client acknowledged them waits behind them
  // in the server's send queue (Nagle's algorithm), and a server that then
  // aborts the connection (RST) throws the response away: the target looks
  // unreachable. On such a reset, before any byte of the response, repeat the
  // request once limited to TLS 1.2, where the tickets are part of the
  // handshake and nothing is left unacknowledged in front of the response.
  // If the target does not accept TLS 1.2, report the original reset. The
  // request was already sent once, so the target receives it twice.
  private async request(
    options: Request,
    attempt = 0
  ): Promise<{
    statusCode: number;
    headers: Record<string, string | string[]>;
    rawBody: Buffer;
    ttfb: number;
  }> {
    try {
      return await this.requestOnce(options, attempt > 0);
    } catch (err) {
      if (
        attempt >= HttpRequestExecutor.RESET_BEFORE_RESPONSE_RETRIES ||
        !this.isResetBeforeResponse(err)
      ) {
        throw err;
      }

      logger.warn(
        'The target reset the connection before sending a response, retrying "%s %s" once with TLS 1.2',
        options.method,
        TargetUrl.redact(options.url)
      );

      return this.retryWithTls12(options, attempt + 1, err);
    }
  }

  private async retryWithTls12(
    options: Request,
    attempt: number,
    originalError: unknown
  ): Promise<{
    statusCode: number;
    headers: Record<string, string | string[]>;
    rawBody: Buffer;
    ttfb: number;
  }> {
    try {
      return await this.request(options, attempt);
    } catch (err) {
      const { tlsEstablished } = (err ?? {}) as { tlsEstablished?: boolean };

      // The target refused TLS 1.2: the retry says nothing about the request.
      throw tlsEstablished ? err : originalError;
    }
  }

  private isResetBeforeResponse(err: unknown): boolean {
    const { code, tlsEstablished, osErrno, responseBytes } = (err ?? {}) as {
      code?: unknown;
      tlsEstablished?: boolean;
      osErrno?: number;
      responseBytes?: number;
    };

    return (
      code === 'ECONNRESET' &&
      Boolean(tlsEstablished) &&
      typeof osErrno === 'number' &&
      osErrno > 0 &&
      responseBytes === 0
    );
  }

  private requestOnce(
    options: Request,
    maxTls12: boolean
  ): Promise<{
    statusCode: number;
    headers: Record<string, string | string[]>;
    rawBody: Buffer;
    ttfb: number;
  }> {
    return new Promise((resolve, reject) => {
      const curl = new Curl();
      let responseBytes = 0;

      this.configureCurl(curl, options);

      if (maxTls12) {
        curl.setOpt('SSLVERSION', HttpRequestExecutor.TLS_1_2_AT_MOST);
      }

      curl.on('header', (chunk: Buffer) => {
        responseBytes += chunk.length;
      });
      curl.on('data', (chunk: Buffer) => {
        responseBytes += chunk.length;
      });

      curl.on(
        'end',
        (statusCode: number, rawBody: Buffer, rawHeaders: HeaderInfo[]) => {
          const ttfbUs = curl.getInfo('STARTTRANSFER_TIME_T') as number;
          const ttfb = Math.round(ttfbUs / 1000);

          const headers = this.parseCurlHeaders(rawHeaders);

          setImmediate(() => curl.close());

          resolve({ statusCode, headers, rawBody, ttfb });
        }
      );

      curl.on('error', (err: Error) => {
        // libcurl reports failures as a CURLcode rather than the Node.js-style
        // code consumers rely on to classify target failures; normalize it.
        const curlCode = CurlErrorMapper.resolveCurlCode(err);

        if (curlCode !== undefined) {
          const osErrno = curl.getInfo('OS_ERRNO') as number;

          Object.assign(err, {
            code: CurlErrorMapper.toErrorCode(curlCode, osErrno),
            osErrno,
            tlsEstablished: (curl.getInfo('APPCONNECT_TIME') as number) > 0,
            responseBytes
          });
        }

        setImmediate(() => curl.close());
        reject(err);
      });

      curl.perform();
    });
  }

  private configureCurl(curl: Curl, options: Request): void {
    curl.enable(CurlFeature.NoDataParsing);

    const parts = TargetUrl.parse(options.url);
    curl.setOpt('URL', `${parts.scheme ?? ''}//${parts.host ?? ''}`);

    if (parts.userinfo) {
      curl.setOpt('USERPWD', parts.userinfo);
    }

    curl.setOpt('REQUEST_TARGET', parts.path);
    // Prevent libcurl from normalising (percent-encoding) the path.
    curl.setOpt('PATH_AS_IS', true);
    curl.setOpt('SSL_VERIFYPEER', false);
    curl.setOpt('SSL_VERIFYHOST', 0);
    curl.setOpt('FOLLOWLOCATION', false);

    this.applyCurlBody(curl, options);
    this.applyCurlTls(curl, options);
    this.applyCurlTimeout(curl, options);
    this.applyCurlHeaders(curl, options);

    if (this.options.reuseConnection || this.shouldApplyKerberos(options)) {
      curl.setOpt('TCP_KEEPALIVE', 1);
      curl.setOpt('TCP_KEEPIDLE', this.KEEP_ALIVE_IDLE_TIMEOUT);
      curl.setMulti(this.sharedMulti);
    } else {
      curl.setOpt('FRESH_CONNECT', 1);
      curl.setOpt('FORBID_REUSE', 1);
    }

    this.applyCurlKerberos(curl, options);

    const proxyUrl = this.resolveProxy(options);

    if (proxyUrl) {
      curl.setOpt('PROXY', proxyUrl);
    }

    curl.setOpt('NOBODY', options.method === 'HEAD');
    curl.setOpt('CUSTOMREQUEST', options.method);
  }

  private applyCurlBody(curl: Curl, options: Request): void {
    if (!options.body) return;

    const bodyBuffer = options.encoding
      ? iconv.encode(options.body, options.encoding)
      : Buffer.from(options.body);

    // The body has to reach libcurl as raw bytes. POSTFIELDS cannot be used for
    // that: it only accepts a JS string and the binding re-encodes it as UTF-8,
    // which replaces every byte that is not valid UTF-8 with U+FFFD (EF BF BD)
    // and silently corrupts binary bodies. Feeding the buffer through the read
    // callback keeps it byte-exact.
    let offset = 0;

    curl.setOpt('UPLOAD', true);
    curl.setOpt('INFILESIZE_LARGE', bodyBuffer.length);
    curl.setOpt(
      'READFUNCTION',
      (target: Buffer, size: number, nmemb: number) => {
        const length = Math.min(size * nmemb, bodyBuffer.length - offset);

        if (length <= 0) {
          return 0;
        }

        bodyBuffer.copy(target, 0, offset, offset + length);
        offset += length;

        return length;
      }
    );

    // libcurl replays the body when a request has to be sent twice, e.g. during
    // authentication negotiation. A read callback without a seek callback is
    // reported as non-seekable, which fails the replay.
    curl.setOpt('SEEKFUNCTION', (position: number, origin: number) => {
      let base: number;

      switch (origin) {
        case CurlSeekOrigin.SET:
          base = 0;
          break;
        case CurlSeekOrigin.CUR:
          base = offset;
          break;
        case CurlSeekOrigin.END:
          base = bodyBuffer.length;
          break;
        default:
          // An origin we cannot interpret cannot be resolved to a position.
          // Reporting that is safer than guessing and replaying from the wrong one.
          return CurlSeekResult.FAIL;
      }

      const target = base + position;

      if (target < 0 || target > bodyBuffer.length) {
        return CurlSeekResult.FAIL;
      }

      offset = target;

      return CurlSeekResult.OK;
    });
  }

  private applyCurlTls(curl: Curl, options: Request): void {
    if (options.ca) {
      curl.setOpt('CAINFO_BLOB', options.ca);
    }

    if (options.pfx) {
      curl.setOpt('SSLCERT_BLOB', options.pfx);
      curl.setOpt('SSLCERTTYPE', 'P12');

      if (options.passphrase) {
        curl.setOpt('KEYPASSWD', options.passphrase);
      }
    }
  }

  private applyCurlTimeout(curl: Curl, options: Request): void {
    const timeout = options.timeout ?? this.options.timeout;

    if (typeof timeout === 'number') {
      curl.setOpt('TIMEOUT_MS', timeout);
    }
  }

  private applyCurlHeaders(curl: Curl, request: Request): void {
    const curlHeaders = this.buildCurlHeaders(request);

    // Suppress libcurl's default "User-Agent: node-libcurl/<version>" by
    // setting USERAGENT to an empty string. If the caller supplied their own
    // User-Agent it is already present in curlHeaders and takes precedence via
    // HTTPHEADER, which overrides USERAGENT for that header.
    curl.setOpt('USERAGENT', '');

    if (
      !this.options.reuseConnection &&
      !this.shouldApplyKerberos(request) &&
      !this.hasHeader(request, 'connection')
    ) {
      curlHeaders.push('Connection: close');
    }

    if (request.decompress) {
      // Let libcurl handle decompression automatically.
      curl.setOpt('ACCEPT_ENCODING', '');
    } else if (!this.hasHeader(request, 'accept-encoding')) {
      curlHeaders.push('Accept-Encoding: identity');
    }
    // else: caller header is already in curlHeaders; respect it as-is.

    if (curlHeaders.length > 0) {
      curl.setOpt('HTTPHEADER', curlHeaders);
    }
  }

  private hasHeader(request: Request, headerName: string): boolean {
    return (
      request.headers &&
      Object.keys(request.headers).some(
        (k) => k.toLowerCase() === headerName.toLowerCase()
      )
    );
  }

  private buildCurlHeaders(options: Request): string[] {
    const lines: string[] = [];
    const entries = options.headers ? Object.entries(options.headers) : [];

    for (const [key, value] of entries) {
      if (!key) continue;

      const values = Array.isArray(value) ? value : [value];

      // The Host header requires special handling: libcurl derives Host from
      // the URL by default, but a caller-supplied Host must be forwarded
      // verbatim — it may carry a security-test payload (e.g. Host injection).
      // Passing it via HTTPHEADER overrides libcurl's derived value on the wire.
      lines.push(...values.map((v) => `${key}: ${v ?? ''}`));
    }

    return lines;
  }

  private parseCurlHeaders(
    rawHeaders: HeaderInfo[]
  ): Record<string, string | string[]> {
    const lastHeaders = rawHeaders[rawHeaders.length - 1] ?? {};
    const result: Record<string, string | string[]> = {};

    for (const [key, val] of Object.entries(lastHeaders)) {
      if (key === 'result') continue;

      result[key.toLowerCase()] = val as string;
    }

    return result;
  }

  private resolveProxy(options: Request): string | undefined {
    const { hostname } = TargetUrl.parse(options.url);

    // No resolvable authority: make no proxy decision keyed on a host that
    // does not exist, rather than coercing undefined into the string 'null'
    // inside RegExp.test.
    if (hostname === undefined) {
      return this.options.proxyUrl;
    }

    if (
      this.proxyDomains &&
      !this.proxyDomains.some((domain) => domain.test(hostname))
    ) {
      logger.debug("Not using proxy for URL '%s'", options.url);

      return undefined;
    }

    if (
      this.proxyDomainsBypass &&
      this.proxyDomainsBypass.some((domain) => domain.test(hostname))
    ) {
      logger.debug("Bypassing proxy for URL '%s'", options.url);

      return undefined;
    }

    return this.options.proxyUrl;
  }

  private shouldApplyKerberos(options: Request): boolean {
    if (!this.options.kerberos?.enabled) {
      return false;
    }

    if (!this.kerberosDomains) {
      return true;
    }

    const { hostname } = TargetUrl.parse(options.url);

    // No resolvable authority: no host to match a Kerberos domain against.
    if (hostname === undefined) {
      return false;
    }

    return this.kerberosDomains.some((domain) => domain.test(hostname));
  }

  private applyCurlKerberos(curl: Curl, options: Request): void {
    if (!this.shouldApplyKerberos(options)) {
      return;
    }

    curl.setOpt('HTTPAUTH', CurlAuth.Negotiate);
    curl.setOpt('USERPWD', this.options.kerberos.credentials || ':');

    if (this.options.kerberos.delegation) {
      curl.setOpt('GSSAPI_DELEGATION', CurlGssApi.DelegationFlag);
    }

    logger.debug(
      'Applying Kerberos/SPNEGO authentication for URL "%s"',
      options.url
    );
  }

  private truncateResponse(
    { decompress, encoding, maxContentSize, url }: Request,
    rawBody: Buffer,
    responseHeaders: Record<string, string | string[]>
  ): { body: string; headers: Record<string, string | string[]> } {
    const contentType = this.parseContentType(responseHeaders);
    const { type } = contentType;
    const whiteListedMimeType = this.options.whitelistMimes?.find((mime) =>
      type.startsWith(mime.type)
    );
    const maxSize = whiteListedMimeType
      ? this.options.maxBodySize
      : (maxContentSize ?? this.options.maxContentLength) * 1024;

    let body = rawBody;
    let transform: 'truncated' | 'omitted' | false = false;

    if (decompress) {
      // libcurl already decompressed the body when ACCEPT_ENCODING was set.
      // Remove the content-encoding header so consumers see the decoded body.
      delete responseHeaders['content-encoding'];
    }

    if (body.byteLength > maxSize) {
      const result = this.truncateBody(body, {
        maxSize,
        allowTruncation:
          !whiteListedMimeType || whiteListedMimeType.allowTruncation
      });
      body = result.body;
      transform = result.transform;
    }

    if (transform && whiteListedMimeType) {
      logger.error(
        `The original response body for URL %s was %s because it exceeded the maximum allowed size of %i bytes.`,
        url,
        transform,
        maxSize
      );
    }

    responseHeaders['content-length'] = body.byteLength.toFixed();

    return {
      body: iconv.decode(body, encoding ?? contentType.encoding),
      headers: responseHeaders
    };
  }

  private parseContentType(headers: Record<string, string | string[]>): {
    type: string;
    encoding: string;
  } {
    const contentType =
      (headers['content-type'] as string) || 'application/octet-stream';
    const {
      type,
      parameters: { charset }
    } = safeParse(contentType);

    let encoding: string | undefined = charset;

    if (!encoding || !iconv.encodingExists(encoding)) {
      encoding = 'utf-8';
    }

    return { type, encoding };
  }

  private responseHasNoBody(method: string, statusCode: number): boolean {
    return (
      method === 'HEAD' ||
      (statusCode >= 100 && statusCode < 200) ||
      statusCode === 204 ||
      statusCode === 304
    );
  }

  private truncateBody(
    body: Buffer,
    options: { maxSize: number; allowTruncation: boolean }
  ): { body: Buffer; transform: 'truncated' | 'omitted' } {
    if (options.allowTruncation) {
      logger.debug(
        'Truncate original response body to %i bytes',
        options.maxSize
      );

      return {
        body: body.subarray(0, options.maxSize),
        transform: 'truncated'
      };
    } else {
      logger.debug(
        'Omit original response body because body is bigger than %i bytes',
        options.maxSize
      );

      return { body: Buffer.alloc(0), transform: 'omitted' };
    }
  }

  private async transformScript(script: Request): Promise<Request> {
    const { hostname } = TargetUrl.parse(script.url);

    // No resolvable authority: no host to match a virtual script against.
    if (hostname === undefined) {
      return script;
    }

    const vm = this.virtualScripts.find(hostname);

    if (!vm) {
      return script;
    }

    // Scripts see a decoded, string view of the body. That view is lossy for
    // bytes that are not valid UTF-8, so the original body and its encoding are
    // restored whenever the script leaves the body untouched.
    const decodedBody = script.encoding
      ? iconv.encode(script.body, script.encoding).toString()
      : script.body;

    const result = await vm.exec<ScriptEntrypoint>(
      this.DEFAULT_SCRIPT_ENTRYPOINT,
      {
        ...script.toJSON(),
        body: decodedBody,
        // The body handed to the script is already decoded, so reporting the
        // original `encoding` would describe it incorrectly. Every other option
        // round-trips verbatim.
        encoding: undefined
      }
    );
    // The script is handed the body already decoded and no `encoding`, so one it
    // hands back is either absent or its own addition, and the lossy decoded
    // view is all that is left of the body — restore both. Only a script that
    // asks for an encoding the request did not already have is asking for its
    // own body to be decoded, so pass that through.
    const bodyUntouched = !!result && result.body === decodedBody;
    const encodingUnchanged =
      !result?.encoding || result.encoding === script.encoding;
    const restoreOriginalBody = bodyUntouched && encodingUnchanged;

    return new Request(
      restoreOriginalBody
        ? { ...result, body: script.body, encoding: script.encoding }
        : result
    );
  }

  private async handleResponseScript(
    request: Request,
    response: Response
  ): Promise<Response> {
    const { hostname } = TargetUrl.parse(request.url);

    // No resolvable authority: no host to match a response script against.
    if (hostname === undefined) {
      return response;
    }

    const vm = this.virtualScripts.find(hostname);

    if (!vm || !vm.has(this.RESPONSE_SCRIPT_ENTRYPOINT)) {
      return response;
    }

    const result = await vm.exec<ResponseScriptEntrypoint>(
      this.RESPONSE_SCRIPT_ENTRYPOINT,
      {
        protocol: response.protocol,
        statusCode: response.statusCode,
        headers: response.headers,
        body: response.body
      }
    );

    if (!result) {
      return response;
    }

    return new Response({
      protocol: response.protocol,
      statusCode: result.statusCode ?? response.statusCode,
      headers: result.headers ?? response.headers,
      body: result.body ?? response.body,
      encoding: response.encoding,
      ttfb: response.ttfb
    });
  }

  private async executeRequest(request: Request): Promise<Response> {
    const { statusCode, headers, rawBody, ttfb } = await this.request(request);

    logger.trace(
      'received following response for request %j: headers: %j body: %s',
      {
        url: request.url,
        protocol: this.protocol,
        method: request.method
      },
      { statusCode, headers },
      rawBody
        .slice(0, 500)
        .toString()
        .concat(rawBody.length > 500 ? '...' : '')
    );

    if (this.responseHasNoBody(request.method, statusCode)) {
      logger.debug('The response does not contain any body.');

      return this.handleResponseScript(
        request,
        new Response({
          body: '',
          ttfb,
          headers,
          protocol: this.protocol,
          statusCode
        })
      );
    }

    const { body, headers: finalHeaders } = this.truncateResponse(
      request,
      rawBody,
      headers
    );

    const response = new Response({
      body,
      ttfb,
      encoding: request.encoding,
      headers: finalHeaders,
      protocol: this.protocol,
      statusCode
    });

    return this.handleResponseScript(request, response);
  }

  private async tryRequestWithCertificates(
    request: Request,
    certs: Cert[]
  ): Promise<Response> {
    const requestsWithCerts: Promise<Response>[] = certs.map(
      async (cert: Cert) => {
        logger.debug(
          'Executing HTTP request with following params: %j',
          request
        );
        try {
          await request.loadCert(cert);

          const response = await this.executeRequest(request);
          this.certificatesCache.add(request, cert);

          return response;
        } catch (error) {
          logger.warn(
            this.isCertificateFailure(error)
              ? `The TLS connection with certificate ${cert.path} failed: ${error}`
              : `Request with certificate ${cert.path} failed: ${error}`
          );
          throw error;
        }
      }
    );

    // @ts-expect-error TS forces to use es2021
    const anySucceeded: Promise<Response> = Promise.any(requestsWithCerts);

    try {
      return await anySucceeded;
    } catch (err) {
      // Promise.any rejects with an AggregateError that has no code of its
      // own; report the failure of the request instead, so the real error
      // code (e.g. ECONNRESET) reaches the bridges instead of UNKNOWN.
      throw this.pickCertificateRequestFailure(err);
    }
  }

  // A connection reset by the target after the TLS handshake is not a
  // certificate problem: the target accepted the TLS connection and the
  // request was already sent. A rejected client certificate shows up either
  // before the handshake completes or, with TLS 1.3, as a TLS alert that
  // libcurl reports without an OS errno.
  private isCertificateFailure(error: unknown): boolean {
    const { tlsEstablished, osErrno } = error as {
      tlsEstablished?: boolean;
      osErrno?: number;
    };

    if (tlsEstablished && typeof osErrno === 'number' && osErrno > 0) {
      return false;
    }

    return Helpers.isTlsCertError(error as Error);
  }

  private pickCertificateRequestFailure(err: unknown): unknown {
    const { errors } = (err ?? {}) as { errors?: unknown[] };

    if (!Array.isArray(errors) || errors.length === 0) {
      return err;
    }

    // With several certificates, the failure that is not about a certificate
    // says more about the target than a rejected certificate does.
    return (
      errors.find((error: unknown) => !this.isCertificateFailure(error)) ??
      errors[0]
    );
  }
}
