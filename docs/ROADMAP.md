# reqx — Roadmap

**Simple and fast HTTP request information extraction utilities for Go.**

Modul: `github.com/bakhod1r/reqx` · Go 1.22+

Bog'liqliklar: stdlib + `github.com/bakhod1r/alx` (Accept-Language) + `github.com/bakhod1r/uax` (User-Agent, Client Hints).

Scope: **server-side** — handler'ga kelgan `*http.Request` dan ma'lumot chiqarish.

---

## Fayl tuzilishi (MVP)

```
reqx/
  go.mod
  reqx.go        // Info struct, Extract(r)
  request.go     // Method, Protocol, FullURL
  path.go        // Path, PathValue, PathParams
  query.go       // Query, QueryString, QueryInt, QueryBool
  header.go      // Header, Headers, ContentType, UserAgent, Referer, Accept-Language
  content.go     // IsJSON, IsForm, IsMultipart, Accepts, AcceptsJSON, Charset
  cookies.go     // Cookie, Cookies, HasCookie
  tls.go         // IsTLS, TLSVersion, TLSCipherSuite, TLSServerName, ForwardedProto
  ip.go          // IP, ClientIP, ClientIPTrusted
  user_agent.go  // UA, IsBot, IsMobile, Browser, OS (uax)
  context.go     // Middleware, Parsed, FromContext, From
  clienthello.go // CaptureListener, ConnContext, ClientHello parser
  fingerprint.go // TLSFingerprint, JA3, JA4
  request_id.go  // RequestID, GenerateRequestID
  redact.go      // Info.Redacted, sensitive header/query ro'yxati
  info_format.go // Info.String, Info.LogValue, Info.MarshalJSON
  doc.go
  *_test.go
  client/        // outgoing HTTP client (alohida paket, erta bosqich)
```

`client/` — outgoing so'rovlar uchun fluent client. Root paket faqat incoming request bilan ishlaydi; ajratish `Get`, `Query`, `Header` nomlarining ikki ma'noda ishlatilishini oldini oladi. Retry, middleware, circuit breaker, metrikalar hali yo'q.

---

## M1 — MVP (v0.1)

### Asosiy API

```go
info := reqx.Info(r)
```

```go
type Info struct {
    Method        string
    URL           string
    Path          string
    Query         string
    Headers       http.Header
    Host          string
    RemoteAddr    string
    UserAgent     string
    Referer       string
    ContentType   string
    ContentLength int64
    Protocol      string
    TLS           bool
}
```

### Yordamchi funksiyalar

```go
func Method(r *http.Request) string
func Path(r *http.Request) string
func Query(r *http.Request) url.Values
func IP(r *http.Request) string           // faqat RemoteAddr, port olib tashlangan
func ClientIP(r *http.Request) string     // proxy-aware
func UserAgent(r *http.Request) string
func ContentType(r *http.Request) string  // parametrsiz: "application/json"
func IsTLS(r *http.Request) bool
func Header(r *http.Request, key string) string
```

### Dizayn qoidalari

- **Nil-safe:** `r == nil` bo'lsa zero value qaytadi, panic yo'q. `r.URL == nil` ham tekshiriladi.
- **Allocatsiya:** yordamchi funksiyalar allocatsiyasiz (string slice/field'lar). `Info(r)` bitta struct qaytaradi, `Headers` — original `http.Header` ga reference (nusxa emas; hujjatda ochiq yozilsin, o'zgartirmaslik kerak).
- **`ContentType`** `mime.ParseMediaType` orqali — `"application/json; charset=utf-8"` dan `"application/json"`. Parse xato bo'lsa raw qiymat.
- **`Query`** — `r.URL.Query()` (har chaqiruvda parse qiladi). `Info.Query` esa raw string `r.URL.RawQuery`.
- **`URL`** — to'liq rekonstruksiya: scheme + host + path + query. Server request'da `r.URL.Scheme` bo'sh, shuning uchun `IsTLS` dan aniqlanadi.
- **`Protocol`** — `r.Proto` (`"HTTP/1.1"`, `"HTTP/2.0"`).
- **`IsTLS`** — `r.TLS != nil`. Proxy ortida bo'lsa `X-Forwarded-Proto` alohida funksiya bilan (M2), default'da ishonmaydi.

### ClientIP — proxy-aware

Tartib:

1. `X-Forwarded-For` — **eng chapdagi** IP (original client). Bir nechta header bo'lsa hammasi birlashtiriladi.
2. `X-Real-IP`
3. `r.RemoteAddr` (port olib tashlangan)

**Security ogohlantirish (docs va godoc'da yozilsin):**

`X-Forwarded-For` va `X-Real-IP` — mijoz tomonidan soxtalashtirilishi mumkin. `ClientIP` faqat ishonchli reverse proxy ortida ishlatilsin. Rate limiting, ban, audit log kabi security qarorlari uchun to'g'ridan-to'g'ri ishlatish spoofing'ga olib keladi.

Shuning uchun MVP'da ikkinchi, xavfsiz variant ham bo'ladi:

```go
// Faqat ishonchli proxy ro'yxatidan kelgan hop'larni qabul qiladi,
// o'ngdan chapga yurib birinchi ishonchsiz IP ni qaytaradi.
func ClientIPTrusted(r *http.Request, trusted []netip.Prefix) string
```

Parsing detallari:
- `netip.ParseAddr` ishlat (`net.IP` emas) — allocatsiyasiz, tezroq.
- IPv6 bracket forma qo'llab-quvvatlanadi: `[::1]:8080`.
- Yaroqsiz IP tashlab yuboriladi, keyingisiga o'tadi.
- Hech narsa topilmasa bo'sh string.

### Test

- `httptest.NewRequest` bilan table-driven test.
- Nil request, nil URL, bo'sh header, IPv6, bir nechta `X-Forwarded-For`, spoofed header case.
- Benchmark: `Info`, `ClientIP`.

---

## M2 — Kengaytirilgan info (v0.2)

- **Cookies:** `Cookie(r, name) string`, `Cookies(r) []*http.Cookie`, `HasCookie(r, name) bool`.
- **Path params:** Go 1.22 `r.PathValue(name)` wrapper + `PathParams(r, names...) map[string]string`.
- **Query helper'lar:** `QueryString`, `QueryInt`, `QueryBool`, `QueryDefault` — typed va default qiymatli.
- **Forwarded:** `Scheme(r)` / `ForwardedProto(r)` — RFC 7239 `Forwarded` header + `X-Forwarded-Proto` / `X-Forwarded-Host`.
- **TLS info:** `TLSVersion(r)`, `TLSCipherSuite(r)`, `TLSServerName(r)`, client cert subject.
- **Request ID:** `RequestID(r)` — `X-Request-ID` / `X-Correlation-ID`; yo'q bo'lsa generatsiya qiladigan `middleware.RequestID` (stdlib `crypto/rand`).
- **Content info:** `IsJSON(r)`, `IsForm(r)`, `IsMultipart(r)`, `Charset(r)`, `AcceptsJSON(r)`.
- **Bot/UA:** ✅ `github.com/bakhod1r/uax` orqali:
  - `UA(r) *uax.Client` — User-Agent + Client Hints + Sec-Fetch-* + Accept birga parse qilinadi.
  - `IsBot(r)`, `IsMobile(r)`, `Browser(r) (name, version)`, `OS(r) (family, version)`.
  - Client Hints ustun: `Sec-CH-UA-Mobile: ?1` legacy string'dan kuchliroq.
  - `UA` haqiqiy ish qiladi (~5 µs, 17 alloc). Har so'rovda **bir marta** chaqirilsin, qisqa yordamchilarni takror emas.
  - `IsBot` — signature-based. Access control emas: har kim istagan User-Agent yuboradi. Buning uchun `UA(r).SpoofScore` va `UA(r).Verdict`.

---

## M3 — Ergonomika (v0.3) ✅

- `Info.Redacted(extra ...string)` — sezgir header va query parametrlari `[REDACTED]` bilan maskalangan **nusxa**. Original `http.Header` o'zgarmaydi.
  - Header: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, `X-Csrf-Token`.
  - Query: `token`, `access_token`, `refresh_token`, `id_token`, `code`, `api_key`, `apikey`, `password`, `secret`, `signature`. `Info.URL` ichidagi query ham tozalanadi.
  - Query parse bo'lmasa — butunlay `[REDACTED]`, xom holda chiqmaydi.
- `Info.String()`, `Info.LogValue()` (`slog.LogValuer`), `Info.MarshalJSON()` — **uchalasi ham avtomatik redact qiladi**. Qoida: `Info` biror joyga chiqarilsa, maskalangan chiqadi. Xom qiymat kerak bo'lsa struct maydoniga to'g'ridan-to'g'ri murojaat qilinadi.
- `LogValue` header'larni umuman chiqarmaydi (log shovqini + kutilmagan ma'lumot). Kerak bo'lsa `Info.Redacted().Headers` ochiq beriladi.

Cheklov: redaction **nom bo'yicha** ishlaydi. Paket bilmagan header/parametrdagi sirni ushlamaydi — `Redacted("X-My-Secret")` bilan ochiq berilsin.

Qolgan: `WithOptions` — qaysi maydonlar to'ldirilsin (og'ir maydonlarni o'tkazib yuborish).

---

## M4 — Request context qatlami (v0.4) ✅

Qimmat helper'lar (`UA` ~4.4 µs, TLS fingerprint — raw ClientHello parse) har so'rovda **bir marta** hisoblanadi, keyin hamma downstream bepul o'qiydi.

```go
mux.Handle("/", reqx.Middleware(
    reqx.WithTrustedProxies(netip.MustParsePrefix("10.0.0.0/8")),
    reqx.WithGeneratedRequestID(),
)(handler))

// handler ichida:
p := reqx.FromContext(r.Context())
p.Info()         // Info
p.UA()           // *uax.Client
p.ClientIP()     // trusted-proxy sozlamasini hurmat qiladi
p.Fingerprint()  // *TLSFingerprint
p.RequestID()
p.IsBot()
```

- Middleware o'zi **hech narsa parse qilmaydi** — faqat bo'sh `*Parsed` ilib qo'yadi. So'ramagan handler to'lamaydi.
- Har maydon `sync.Once` bilan, `*Parsed` concurrent-safe (`-race` toza).
- Cached `UA()`: **5.3 ns/op, 0 alloc** (parse 4416 ns/op, 17 alloc) — ~830x.
- `reqx.From(r)` — middleware o'rnatilmagan bo'lsa ham ishlaydi, faqat cache yo'qoladi.
- `*Parsed` nil-safe.

---

## M5 — TLS fingerprint (JA3 / JA4) ✅

User-Agent — mijoz **nima deyishi**. TLS ClientHello — TLS stack **aslida nima ekani**. Ikkalasi qarama-qarshi bo'lsa, bu spoofing signali. `curl-impersonate`, `requests`, headless brauzer — Chrome User-Agent yubora oladi, ClientHello'ni to'liq taqlid qila olmaydi.

```go
ln, _ := net.Listen("tcp", ":443")
srv := &http.Server{Handler: h, ConnContext: reqx.ConnContext}
srv.ServeTLS(reqx.CaptureListener(ln), certFile, keyFile)

// handler ichida:
fp := reqx.Fingerprint(r)
fp.JA4    // "t13i2013h2_8daaf6152771_b0da82dd1658"
fp.JA3    // md5 hex
fp.Hello  // parsed ClientHello
```

Go'ning `tls.ClientHelloInfo` extension **ro'yxatini bermaydi**, JA3/JA4 esa aynan shuni talab qiladi. Shuning uchun `CaptureListener` xom ClientHello baytlarini o'zi o'qiydi va parse qiladi.

- Bir ulanishga bitta record nusxasi (max 16KB), keyin yozib olish to'xtaydi. Steady-state trafik tegilmaydi.
- Parser to'liq bounds-checked (`cursor`) — kirish attacker nazoratida. Buzuq handshake xato qaytaradi, panic emas.
- GREASE (RFC 8701) qiymatlari hamma ro'yxatdan olib tashlanadi, aks holda fingerprint har ulanishda o'zgarardi.
- JA4 saralangan cipher/extension ustidan hisoblanadi — TLS 1.3 mijozlari extension tartibini randomize qiladi, JA3 esa shundan o'zgarib ketadi.
- Plaintext ulanish yoki `CaptureListener` yo'q bo'lsa — `nil`, xato emas.

**Cheklov:** TLS reverse proxy'da terminate bo'lsa ishlamaydi (Go ilova xom handshake ko'rmaydi).

**Chegara:** fingerprint *implementatsiyani* aniqlaydi, *odamni* emas. Bir xil build'dagi hamma Chrome bitta JA4 beradi. Sinf sifatida ishlatilsin, identifikator yoki autentifikatsiya omili sifatida emas.

---

## M6 — Framework Integrations (v0.5)

- **Gin & Echo:** `gin.Context` va `echo.Context` dan to'g'ridan-to'g'ri `reqx.Info` olish uchun wrapper/adapter.
- **Fiber (fasthttp):** `fasthttp.RequestCtx` dan ma'lumotlarni o'qib, bir xil `reqx.Info` struct'iga o'giradigan maxsus adapter.
- **Chi:** `chi` router parametrlarini (URL params) standart `reqx` api orqali o'qish (yoki standart `r.PathValue` bilan uyg'unligini ta'minlash).
- **Middleware'lar:** Framework'lar uchun tayyor audit/logging middleware'lari (masalan, `reqx.GinLogger()`).

---

```text
reqx (server-side, zero dep)
├── Request info
├── Client IP
├── Headers
├── Query params
├── Path params
├── Cookies
├── User-Agent
├── Content information
├── TLS information
└── Request ID
```

---

**Repo description:**

> Simple and fast HTTP request information extraction utilities for Go.
