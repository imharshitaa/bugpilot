// BugPilot product workspace — interactive sample-data demo.
// Everything in this file runs entirely client-side against the static
// fixtures below. No network requests are made and no real scanner,
// scope guard, or SSRF guard is invoked. Shapes mirror the real finding/
// report schema (see docs/RISK_SCORING.md, docs/REPORTING.md,
// docs/DETECTION_MODULES.md) so the demo is representative, not invented.

(function () {
  'use strict';

  /* =========================================================================
     SAMPLE DATA
     ========================================================================= */

  var TARGETS = [
    { id: 'lab', label: '127.0.0.1:5000 — BugPilot Lab App', host: '127.0.0.1:5000', kind: 'web+api' },
    { id: 'api', label: 'api.example.test/v1 — OpenAPI import', host: 'api.example.test', kind: 'api' },
    { id: 'vulnweb', label: 'testphp.vulnweb.com', host: 'testphp.vulnweb.com', kind: 'web' },
    { id: 'testfire', label: 'demo.testfire.net', host: 'demo.testfire.net', kind: 'web' }
  ];

  // Mirrors config/modules.yaml verbatim (name, description) plus the
  // confidence/CWE/severity values documented in docs/DETECTION_MODULES.md.
  var MODULES = [
    { name: 'xss', cwe: 'CWE-79', severity: 'medium', confidence: 0.72, desc: 'Reflected and basic injection-style XSS checks.' },
    { name: 'sqli', cwe: 'CWE-89', severity: 'high', confidence: 0.85, desc: 'Error-signature SQL injection detection.' },
    { name: 'ssrf', cwe: 'CWE-918', severity: 'high', confidence: 0.68, desc: 'Safe SSRF indicator checks using internal host payloads.' },
    { name: 'auth_bypass', cwe: 'CWE-862', severity: 'critical', confidence: 0.40, desc: 'Missing authentication and access control checks.', gated: true },
    { name: 'misconfig', cwe: 'CWE-16', severity: 'low', confidence: 0.90, desc: 'Missing security header and baseline hardening checks.' },
    { name: 'idor', cwe: 'CWE-639', severity: 'high', confidence: 0.50, desc: 'Object-level authorization checks by ID mutation.', gated: true },
    { name: 'open_redirect', cwe: 'CWE-601', severity: 'medium', confidence: 0.70, desc: 'Open redirect behavior checks.' },
    { name: 'path_traversal', cwe: 'CWE-22', severity: 'high', confidence: 0.78, desc: 'Directory traversal indicator checks.' },
    { name: 'file_inclusion_indicator', cwe: 'CWE-98', severity: 'high', confidence: 0.66, desc: 'File inclusion error-pattern checks.' },
    { name: 'cors_misconfig', cwe: 'CWE-942', severity: 'medium', confidence: 0.74, desc: 'CORS allow-origin misconfiguration checks.' },
    { name: 'csrf', cwe: 'CWE-352', severity: 'medium', confidence: 0.55, desc: 'Missing CSRF token checks in forms.', gated: true },
    { name: 'rate_limit_bruteforce', cwe: 'CWE-307', severity: 'medium', confidence: 0.55, desc: 'Rate limiting and brute-force resistance checks.', gated: true },
    { name: 'jwt_validation_weaknesses', cwe: 'CWE-347', severity: 'high', confidence: 0.65, desc: 'Weak JWT validation and insecure token handling checks.' },
    { name: 'insecure_deserialization', cwe: 'CWE-502', severity: 'high', confidence: 0.70, desc: 'Insecure deserialization error-pattern checks.' },
    { name: 'business_logic_abuse', cwe: 'CWE-840', severity: 'medium', confidence: 0.50, desc: 'Business workflow and tampering abuse indicators.', gated: true },
    { name: 'graphql_specific_testing', cwe: '—', severity: 'medium', confidence: 0.80, desc: 'GraphQL introspection and endpoint exposure checks.' },
    { name: 'file_upload_testing', cwe: 'CWE-434', severity: 'high', confidence: 0.40, desc: 'File upload validation and restriction weakness checks.', gated: true },
    { name: 'xxe', cwe: 'CWE-611', severity: 'high', confidence: 0.72, desc: 'XML External Entity parsing indicator checks.' },
    { name: 'bfla', cwe: 'CWE-862', severity: 'high', confidence: 0.45, desc: 'Broken function-level authorization checks on common privileged paths.', gated: true }
  ];
  var MODULE_BY_NAME = {};
  MODULES.forEach(function (m) { MODULE_BY_NAME[m.name] = m; });

  var CWE_NAMES = {
    'CWE-79': 'Cross-Site Scripting', 'CWE-89': 'SQL Injection',
    'CWE-918': 'Server-Side Request Forgery', 'CWE-862': 'Missing Authorization',
    'CWE-16': 'Configuration', 'CWE-639': 'Authorization Bypass Through User-Controlled Key',
    'CWE-601': "URL Redirection to Untrusted Site ('Open Redirect')", 'CWE-22': 'Path Traversal',
    'CWE-98': 'Improper Control of Filename for Include/Require Statement',
    'CWE-942': 'Permissive Cross-domain Policy with Untrusted Domains',
    'CWE-352': 'Cross-Site Request Forgery', 'CWE-307': 'Improper Restriction of Excessive Authentication Attempts',
    'CWE-347': 'Improper Verification of Cryptographic Signature', 'CWE-502': 'Deserialization of Untrusted Data',
    'CWE-840': 'Business Logic Errors', 'CWE-434': 'Unrestricted Upload of Dangerous File Type',
    'CWE-611': 'Improper Restriction of XML External Entity Reference', '—': 'Not CWE-mapped'
  };

  var API_PROFILE_MODULES = ['auth_bypass', 'idor', 'bfla', 'jwt_validation_weaknesses', 'cors_misconfig', 'rate_limit_bruteforce', 'graphql_specific_testing', 'business_logic_abuse', 'insecure_deserialization', 'xxe', 'ssrf'];
  var WEB_PROFILE_MODULES = ['xss', 'sqli', 'misconfig', 'open_redirect', 'path_traversal', 'file_inclusion_indicator', 'csrf', 'file_upload_testing', 'ssrf'];

  function profileModules(p) {
    if (p === 'api') return API_PROFILE_MODULES;
    if (p === 'web') return WEB_PROFILE_MODULES;
    return MODULES.map(function (m) { return m.name; });
  }

  // One finding per module. Finding #1 (xss) is a real captured example from
  // an authorized scan run against the bundled lab app during this project's
  // own validation pass; every other row is illustrative, built from the same
  // field shape. risk_score/risk_rating are computed per docs/RISK_SCORING.md
  // and intentionally diverge from the module's default `severity` where
  // confidence is low — that gap is the point of the confidence gate.
  var FINDINGS = [
    f('xss', 'http://127.0.0.1:5000/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', 'GET',
      '<script>alert(1)</script>', 'Payload reflected unescaped in response body (search results template).',
      true, 52, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1,
      'Escape/encode all user input before reflecting it into HTML context; prefer a templating engine with autoescaping on by default.',
      { status_code: 200, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 1842 },
      'real capture'),
    f('sqli', "http://127.0.0.1:5000/search?q=%27%20OR%20%271%27%3D%271", 'GET',
      "' OR '1'='1", "Database error signature ('sqlite3.OperationalError: near \"OR\"') returned in response body.",
      true, 78, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8,
      'Use parameterized queries / an ORM exclusively; never interpolate request input into SQL strings.',
      { status_code: 500, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 612 }),
    f('ssrf', 'http://127.0.0.1:5000/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F', 'GET',
      'http://169.254.169.254/latest/meta-data/', 'Response body contains cloud metadata-shaped content after internal-host payload.',
      true, 72, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N', 8.6,
      'Validate and allowlist outbound destinations server-side; block link-local/metadata ranges before issuing the request.',
      { status_code: 200, content_type: 'application/json', server: 'Werkzeug/2.2 Python/3.11', content_length: 231 }),
    f('auth_bypass', 'http://127.0.0.1:5000/account', 'GET', '(no Authorization header / session cookie)',
      'Response shape for the unauthenticated request closely matched the authenticated baseline captured for this route.',
      false, 81, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', 9.1,
      'Enforce a server-side session/authorization check on every protected route; do not rely on client-side gating.',
      { status_code: 200, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 1190 }),
    f('misconfig', 'http://127.0.0.1:5000/', 'GET', '(none — passive header check)',
      'Response missing Content-Security-Policy, X-Frame-Options and X-Content-Type-Options headers.',
      true, 34, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N', 4.3,
      'Set a baseline security header policy (CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff) at the framework/proxy level.',
      { status_code: 200, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 2310 }),
    f('idor', 'http://127.0.0.1:5000/item?id=3', 'GET', 'id=3 (sequential mutation of id=2)',
      "Mutating the sequential 'id' parameter returned a different user's record with no authorization check observed.",
      false, 61, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', 6.5,
      'Authorize the requested object against the caller’s session on every access, not just on the create path; prefer non-sequential identifiers.',
      { status_code: 200, content_type: 'application/json', server: 'Werkzeug/2.2 Python/3.11', content_length: 164 }),
    f('open_redirect', 'http://127.0.0.1:5000/go?next=https%3A%2F%2Fevil.example.test', 'GET', 'https://evil.example.test',
      'Server issued a 302 redirect directly to the attacker-controlled next= value with no destination allowlist.',
      true, 50, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N', 4.7,
      'Validate redirect targets against an allowlist of known-safe paths/hosts; never redirect to a raw user-controlled URL.',
      { status_code: 302, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 219 }),
    f('path_traversal', 'http://127.0.0.1:5000/files?path=..%2F..%2F..%2F..%2Fetc%2Fpasswd', 'GET', '../../../../etc/passwd',
      'Response body contains a passwd-shaped file listing after a traversal payload in the path parameter.',
      true, 74, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 7.5,
      'Resolve and canonicalize file paths server-side and reject any path that escapes the intended base directory.',
      { status_code: 200, content_type: 'text/plain', server: 'Werkzeug/2.2 Python/3.11', content_length: 1023 }),
    f('file_inclusion_indicator', 'http://127.0.0.1:5000/page?file=..%2F..%2Fconfig.php', 'GET', '../../config.php',
      'Response contains a PHP include/require error signature for the supplied file parameter.',
      true, 68, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N', 7.3,
      'Never pass user input directly into an include/require call; map requested names to a fixed allowlist of templates.',
      { status_code: 500, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 388 }),
    f('cors_misconfig', 'http://127.0.0.1:5000/api/v1/users', 'GET', "Origin: https://attacker.example",
      'Response reflected the arbitrary Origin header back in Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true.',
      true, 58, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', 6.8,
      'Never pair a reflected/wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true; use an explicit origin allowlist.',
      { status_code: 200, content_type: 'application/json', server: 'Werkzeug/2.2 Python/3.11', content_length: 402 }),
    f('csrf', 'http://127.0.0.1:5000/login', 'POST', '(form submission, no token field present)',
      'Login form has no recognized anti-CSRF token field (csrf_token/_token/authenticity_token).',
      false, 42, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N', 4.3,
      'Add a per-session anti-CSRF token to all state-changing forms, or rely on SameSite=Strict/Lax cookies plus origin checks.',
      { status_code: 200, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 980 }),
    f('rate_limit_bruteforce', 'http://127.0.0.1:5000/login', 'POST', '50 sequential login attempts, same credentials',
      'No lockout, backoff, or CAPTCHA observed after 50 consecutive failed login attempts from one session.',
      false, 45, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 5.3,
      'Add rate limiting and progressive lockout/backoff on authentication endpoints; consider CAPTCHA after a small failure threshold.',
      { status_code: 401, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 210 }),
    f('jwt_validation_weaknesses', 'http://127.0.0.1:5000/api/v1/session', 'GET', 'JWT with header alg=none, signature stripped',
      "Server accepted a token with alg=none and no signature, returning an authenticated-looking response.",
      true, 68, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', 8.1,
      'Explicitly allowlist accepted signing algorithms server-side and reject alg=none; verify signature on every request.',
      { status_code: 200, content_type: 'application/json', server: 'Werkzeug/2.2 Python/3.11', content_length: 143 }),
    f('insecure_deserialization', 'http://127.0.0.1:5000/api/v1/import', 'POST', 'crafted pickle-shaped byte payload',
      'Deserializer raised an exception signature consistent with attempting to instantiate an unexpected object graph.',
      true, 73, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 8.8,
      'Never deserialize untrusted input with a format capable of arbitrary object instantiation (e.g. pickle); use a safe, schema-validated format like JSON.',
      { status_code: 500, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 455 }),
    f('business_logic_abuse', 'http://127.0.0.1:5000/cart/checkout', 'POST', 'quantity=-5',
      'Server accepted a negative quantity value and reflected a reduced total back without server-side validation.',
      false, 48, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N', 6.4,
      'Validate business-meaningful values (quantity, price, currency) server-side regardless of client-side constraints.',
      { status_code: 200, content_type: 'application/json', server: 'Werkzeug/2.2 Python/3.11', content_length: 176 }),
    f('graphql_specific_testing', 'http://127.0.0.1:5000/graphql', 'POST', 'IntrospectionQuery',
      'Full schema returned for an unauthenticated introspection query, exposing internal type/field names.',
      true, 56, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', 5.3,
      'Disable introspection in production, or gate it behind authentication; avoid exposing internal schema details publicly.',
      { status_code: 200, content_type: 'application/json', server: 'Werkzeug/2.2 Python/3.11', content_length: 3021 }),
    f('file_upload_testing', 'http://127.0.0.1:5000/upload', 'POST', 'evil.php.jpg (no accept restriction observed)',
      'Upload form has no client-side accept attribute or visible extension/type restriction.',
      false, 44, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:N/I:L/A:N', 4.9,
      'Enforce file type/size validation server-side (content sniffing, not just extension), store uploads outside the web root.',
      { status_code: 200, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 530 }),
    f('xxe', 'http://127.0.0.1:5000/api/v1/import/xml', 'POST', '<!ENTITY xxe SYSTEM "file:///etc/hostname">',
      'Response body contains the contents of the referenced local file, confirming external entity resolution.',
      true, 70, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 7.1,
      'Disable DTD processing and external entity resolution in the XML parser configuration; prefer a safe parser mode by default.',
      { status_code: 200, content_type: 'application/xml', server: 'Werkzeug/2.2 Python/3.11', content_length: 301 }),
    f('bfla', 'http://127.0.0.1:5000/admin', 'GET', '(low-privilege session, no elevated role)',
      "Common privileged path returned 200 with admin-panel-shaped content under a non-admin session.",
      false, 75, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N', 8.0,
      'Check function-level authorization (role/permission) server-side on every privileged route, not only at the UI layer.',
      { status_code: 200, content_type: 'text/html; charset=utf-8', server: 'Werkzeug/2.2 Python/3.11', content_length: 890 })
  ];

  function f(module, endpoint, method, payload, evidence, reproduced, risk_score, cvss_vector, cvss_score, mitigation, resp, tag) {
    var m = MODULE_BY_NAME[module] || MODULES.filter(function (x) { return x.name === module; })[0];
    var score = risk_score;
    var rating = score >= 85 ? 'critical' : score >= 70 ? 'high' : score >= 45 ? 'medium' : 'low';
    return {
      id: module + '-' + Math.abs(hashStr(endpoint)).toString(36),
      type: module, normalized_type: module, module: module,
      cwe: MODULE_BY_NAME[module] ? MODULE_BY_NAME[module].cwe : '—',
      cwe_name: CWE_NAMES[MODULE_BY_NAME[module] ? MODULE_BY_NAME[module].cwe : '—'],
      severity: MODULE_BY_NAME[module] ? MODULE_BY_NAME[module].severity : 'medium',
      confidence: MODULE_BY_NAME[module] ? MODULE_BY_NAME[module].confidence : 0.6,
      gated: !!(MODULE_BY_NAME[module] && MODULE_BY_NAME[module].confidence < 0.6),
      endpoint: endpoint, method: method, payload: payload, evidence: evidence,
      reproduced: reproduced, risk_score: score, risk_rating: rating,
      cvss_vector: cvss_vector, cvss_score: cvss_score, mitigation: mitigation,
      target_response: resp, tag: tag || null
    };
  }
  function hashStr(s) { var h = 0; for (var i = 0; i < s.length; i++) { h = (h << 5) - h + s.charCodeAt(i); h |= 0; } return h; }

  function reproCurl(finding) {
    var method = (finding.method || 'GET').toUpperCase();
    var url = finding.endpoint;
    if (method === 'GET') return 'curl -i \'' + url + '\'';
    return 'curl -i -X ' + method + ' \'' + url.split('?')[0] + '\' --data \'' + String(finding.payload).replace(/'/g, "'\\''") + '\'';
  }

  /* ---- Attack surface graph (fixed radial layout, illustrative sample) ---- */
  var GRAPH = (function () {
    var nodes = [
      { id: 'target', label: '127.0.0.1:5000', type: 'target', x: 450, y: 290, r: 24 },
      { id: 'host-web', label: 'web app', type: 'host', x: 200, y: 150, r: 16, parent: 'target', detail: { kind: 'Web application', discovered: 'Initial recon / crawl', ports: '5000/tcp (HTTP)' } },
      { id: 'host-api', label: 'api', type: 'host', x: 700, y: 150, r: 16, parent: 'target', detail: { kind: 'JSON API', discovered: 'OpenAPI import (sample/openapi_sample.json)', ports: '5000/tcp (HTTP, /api prefix)' } },
      { id: 'host-admin', label: 'admin surface', type: 'host', x: 450, y: 520, r: 16, parent: 'target', detail: { kind: 'Privileged surface', discovered: 'bfla common-path probe', ports: '5000/tcp (HTTP)' } },

      { id: 'ep-root', label: '/', type: 'endpoint', x: 70, y: 70, r: 10, parent: 'host-web', method: 'GET', via: 'crawl', module: 'misconfig' },
      { id: 'ep-search', label: '/search', type: 'endpoint', x: 40, y: 170, r: 10, parent: 'host-web', method: 'GET', via: 'crawl', module: 'xss' },
      { id: 'ep-login', label: '/login', type: 'endpoint', x: 95, y: 270, r: 10, parent: 'host-web', method: 'POST', via: 'crawl', module: 'csrf' },
      { id: 'ep-account', label: '/account', type: 'endpoint', x: 205, y: 300, r: 10, parent: 'host-web', method: 'GET', via: 'authenticated crawl', module: 'auth_bypass' },
      { id: 'ep-files', label: '/files', type: 'endpoint', x: 275, y: 90, r: 10, parent: 'host-web', method: 'GET', via: 'crawl', module: 'path_traversal' },

      { id: 'ep-users', label: '/users', type: 'endpoint', x: 840, y: 65, r: 10, parent: 'host-api', method: 'GET/POST', via: 'openapi', module: null },
      { id: 'ep-users-id', label: '/users/{id}', type: 'endpoint', x: 870, y: 160, r: 10, parent: 'host-api', method: 'GET/DELETE', via: 'openapi', module: 'idor' },
      { id: 'ep-session', label: '/api/v1/session', type: 'endpoint', x: 800, y: 255, r: 10, parent: 'host-api', method: 'GET', via: 'authenticated crawl', module: 'jwt_validation_weaknesses' },
      { id: 'ep-import', label: '/api/v1/import', type: 'endpoint', x: 700, y: 275, r: 10, parent: 'host-api', method: 'POST', via: 'crawl', module: 'insecure_deserialization' },
      { id: 'ep-import-xml', label: '/api/v1/import/xml', type: 'endpoint', x: 615, y: 220, r: 10, parent: 'host-api', module: 'xxe', method: 'POST', via: 'crawl' },
      { id: 'ep-graphql', label: '/graphql', type: 'endpoint', x: 615, y: 85, r: 10, parent: 'host-api', method: 'POST', via: 'crawl', module: 'graphql_specific_testing' },

      { id: 'ep-admin', label: '/admin', type: 'endpoint', x: 350, y: 555, r: 10, parent: 'host-admin', method: 'GET', via: 'bfla common-path probe', module: 'bfla' },
      { id: 'ep-api-admin', label: '/api/admin', type: 'endpoint', x: 555, y: 555, r: 10, parent: 'host-admin', method: 'GET', via: 'bfla common-path probe', module: 'bfla' }
    ];
    var byId = {};
    nodes.forEach(function (n) { byId[n.id] = n; });
    return { nodes: nodes, byId: byId };
  })();

  function findingsForEndpointPath(path) {
    return FINDINGS.filter(function (fnd) {
      var p = fnd.endpoint.replace(/^https?:\/\/[^/]+/, '').split('?')[0];
      return p === path || p.indexOf(path) === 0;
    });
  }
  function highestSeverityAt(nodeId) {
    var node = GRAPH.byId[nodeId];
    if (!node) return null;
    if (node.type === 'endpoint') {
      var m = node.module; if (!m) return null;
      var fnd = FINDINGS.filter(function (x) { return x.module === m; })[0];
      return fnd ? fnd.severity : null;
    }
    var children = GRAPH.nodes.filter(function (n) { return n.parent === nodeId; });
    var sevs = children.map(highestSeverityAt).filter(Boolean);
    var order = ['critical', 'high', 'medium', 'low'];
    for (var i = 0; i < order.length; i++) if (sevs.indexOf(order[i]) !== -1) return order[i];
    return null;
  }

  var ASSET_INVENTORY = [
    { asset: '127.0.0.1:5000 (root)', type: 'target', via: 'authorized scope entry', endpoints: 19, findings: 19, sev: 'critical' },
    { asset: 'web app', type: 'web', via: 'crawl', endpoints: 5, findings: 5, sev: 'critical' },
    { asset: 'api', type: 'api', via: 'OpenAPI import + crawl', endpoints: 6, findings: 5, sev: 'high' },
    { asset: 'admin surface', type: 'web', via: 'bfla common-path probe', endpoints: 2, findings: 1, sev: 'high' }
  ];

  /* ---- Scan history (static, illustrative) ---- */
  var SCAN_HISTORY = [
    { id: 'SCAN-1042', target: '127.0.0.1:5000', cmd: 'scan', profile: 'full', status: 'completed', findings: 19, finished: '2026-11-29 14:02', log: scanLog('full', 'scan') },
    { id: 'SCAN-1041', target: 'api.example.test/v1', cmd: 'scan', profile: 'api', status: 'completed', findings: 11, finished: '2026-11-28 10:15', log: scanLog('api', 'scan') },
    { id: 'SCAN-1039', target: 'testphp.vulnweb.com', cmd: 'test', profile: 'web', status: 'completed', findings: 9, finished: '2026-11-27 09:40', log: scanLog('web', 'test') },
    { id: 'SCAN-1035', target: '127.0.0.1:5000', cmd: 'exploit', profile: 'full', status: 'completed', findings: 6, finished: '2026-11-25 16:20', log: scanLog('full', 'exploit') },
    { id: 'SCAN-1030', target: 'demo.testfire.net', cmd: 'scan', profile: 'web', status: 'completed', findings: 9, finished: '2026-11-21 11:05', log: scanLog('web', 'scan') },
    { id: 'SCAN-1022', target: '127.0.0.1:5000', cmd: 'scan', profile: 'full', status: 'completed', findings: 14, finished: '2026-11-14 08:50', log: scanLog('full', 'scan') }
  ];

  function scanLog(profile, cmd) {
    var mods = profileModules(profile);
    var lines = [
      { t: 'bugpilot ' + cmd + ' <target> --scan-profile ' + profile + ' --authorize', c: 'dim' },
      { t: '[authorize] target in scope, SSRF guard armed', c: 'ok' },
      { t: '[recon] fetching headers, banner fingerprint…', c: 'dim' },
      { t: '[discover] crawl + OpenAPI import complete — ' + (4 + mods.length) + ' endpoints', c: 'ok' },
      { t: '[detect] running ' + mods.length + ' modules: ' + mods.join(', '), c: 'dim' }
    ];
    if (cmd === 'test' || cmd === 'exploit') lines.push({ t: '[revalidate] re-sending payloads to confirm reproducibility…', c: 'dim' });
    if (cmd === 'exploit') lines.push({ t: '[lab-validate] isolated validation against lab app…', c: 'dim' });
    lines.push({ t: '[risk] scoring findings (severity, confidence, evidence, endpoint sensitivity)', c: 'dim' });
    lines.push({ t: '[report] writing findings.json, report.md, results.sarif', c: 'ok' });
    lines.push({ t: 'done.', c: 'ok' });
    return lines;
  }

  var PHASES_BY_CMD = {
    scan: ['Authorize & scope check', 'Recon', 'Discover (crawl / OpenAPI)', 'Detect (modules)', 'Risk score', 'Report'],
    test: ['Authorize & scope check', 'Recon', 'Discover (crawl / OpenAPI)', 'Detect (modules)', 'Revalidate reproducibility', 'Risk score', 'Report'],
    exploit: ['Authorize & scope check', 'Recon', 'Discover (crawl / OpenAPI)', 'Detect (modules)', 'Revalidate reproducibility', 'Lab-validate', 'Risk score', 'Report']
  };

  /* ---- OpenAPI sample (mirrors sample/openapi_sample.json verbatim) ---- */
  var OPENAPI = {
    server: 'https://api.example.test/v1',
    paths: [
      { path: '/users', method: 'GET', summary: 'List users', params: ['page (query)'] },
      { path: '/users', method: 'POST', summary: 'Create user', params: [] },
      { path: '/users/{id}', method: 'GET', summary: 'Get a user', params: ['id (path)'] },
      { path: '/users/{id}', method: 'DELETE', summary: 'Delete a user', params: ['id (path)'] }
    ]
  };

  /* ---- Vulnerability intel (mirrors config/known_software_cves.yaml) ---- */
  var CVE_INTEL = [
    { banner: 'Apache/2.4.49', cve: 'CVE-2021-41773', cvss: 7.5, epss: 0.94, kev: true, snapshot: '2024-01-01' },
    { banner: 'Apache/2.4.50', cve: 'CVE-2021-42013', cvss: 9.8, epss: 0.94, kev: true, snapshot: '2024-01-01' },
    { banner: 'nginx/1.3.', cve: 'CVE-2013-2028', cvss: 7.5, epss: 0.11, kev: false, snapshot: '2024-01-01' },
    { banner: 'PHP/5.', cve: 'CVE-2019-11043', cvss: 9.8, epss: 0.94, kev: false, snapshot: '2024-01-01' }
  ];

  /* ---- Differential scan (SCAN-1022 baseline vs SCAN-1042 current) ---- */
  var DIFF = {
    baselineId: 'SCAN-1022', currentId: 'SCAN-1042',
    rows: [
      { status: 'new', type: 'jwt_validation_weaknesses', severity: 'high', endpoint: '/api/v1/session' },
      { status: 'new', type: 'insecure_deserialization', severity: 'high', endpoint: '/api/v1/import' },
      { status: 'new', type: 'xss', severity: 'medium', endpoint: '/search' },
      { status: 'new', type: 'file_inclusion_indicator', severity: 'high', endpoint: '/page' },
      { status: 'new', type: 'graphql_specific_testing', severity: 'medium', endpoint: '/graphql' },
      { status: 'new', type: 'xxe', severity: 'high', endpoint: '/api/v1/import/xml' },
      { status: 'resolved', type: 'open_redirect', severity: 'medium', endpoint: '/go' },
      { status: 'persisting', type: 'sqli', severity: 'high', endpoint: '/search' },
      { status: 'persisting', type: 'misconfig', severity: 'low', endpoint: '/' },
      { status: 'persisting', type: 'cors_misconfig', severity: 'medium', endpoint: '/api/v1/users' },
      { status: 'persisting', type: 'path_traversal', severity: 'high', endpoint: '/files' }
    ]
  };

  /* =========================================================================
     SMALL HELPERS
     ========================================================================= */
  function $(sel, ctx) { return (ctx || document).querySelector(sel); }
  function $all(sel, ctx) { return Array.prototype.slice.call((ctx || document).querySelectorAll(sel)); }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function sevBadge(sev) { return '<span class="sev-badge ' + sev + '">' + sev + '</span>'; }
  function pct(x) { return Math.round(x * 100) + '%'; }
  var SEV_COLOR = { critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--amber)', low: 'var(--blue)' };

  /* =========================================================================
     VIEW ROUTING
     ========================================================================= */
  var VIEWS = ['dashboard', 'attack-surface', 'scans', 'findings', 'api', 'reports'];

  function showView(name) {
    if (VIEWS.indexOf(name) === -1) name = 'dashboard';
    $all('.view').forEach(function (v) { v.classList.toggle('active', v.id === 'view-' + name); });
    $all('.side-link').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-view') === name); });
    if (location.hash.slice(1) !== name) history.replaceState(null, '', '#' + name);
  }

  function wireNav() {
    $all('.side-link').forEach(function (btn) {
      btn.addEventListener('click', function () { showView(btn.getAttribute('data-view')); });
    });
    $all('[data-view-link]').forEach(function (a) {
      a.addEventListener('click', function (e) { e.preventDefault(); showView(a.getAttribute('data-view-link')); });
    });
    var installLink = $('.demo-banner-link');
    if (installLink) installLink.addEventListener('click', function (e) {
      e.preventDefault(); showView('reports');
      setTimeout(function () { var el = $('#install-callout'); if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' }); }, 50);
    });
    window.addEventListener('hashchange', function () { showView(location.hash.slice(1)); });
  }

  /* =========================================================================
     DASHBOARD
     ========================================================================= */
  function renderDashboard() {
    var sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    FINDINGS.forEach(function (fnd) { sevCounts[fnd.severity]++; });

    var stats = [
      { label: 'Endpoints discovered', value: GRAPH.nodes.filter(function (n) { return n.type === 'endpoint'; }).length, sub: '3 hosts · lab target', cls: '' },
      { label: 'Total findings', value: FINDINGS.length, sub: '19 modules run', cls: '' },
      { label: 'Critical', value: sevCounts.critical, sub: 'severity = critical', cls: 'sc-critical' },
      { label: 'High', value: sevCounts.high, sub: 'severity = high', cls: 'sc-high' },
      { label: 'Medium', value: sevCounts.medium, sub: 'severity = medium', cls: 'sc-medium' },
      { label: 'Low', value: sevCounts.low, sub: 'severity = low', cls: 'sc-low' }
    ];
    $('#stat-row').innerHTML = stats.map(function (s) {
      return '<div class="stat-card ' + s.cls + '"><div class="stat-label">' + s.label + '</div><div class="stat-value">' + s.value + '</div><div class="stat-sub">' + s.sub + '</div></div>';
    }).join('');

    var total = FINDINGS.length;
    var order = ['critical', 'high', 'medium', 'low'];
    $('#severity-chart').innerHTML = order.map(function (sev) {
      var w = (sevCounts[sev] / total) * 100;
      return '<span style="width:' + w + '%;background:' + SEV_COLOR[sev] + '"></span>';
    }).join('');
    $('#severity-legend').innerHTML = order.map(function (sev) {
      return '<div><i style="background:' + SEV_COLOR[sev] + '"></i>' + sev + ' — ' + sevCounts[sev] + '</div>';
    }).join('');

    $('#recent-scans-table tbody').innerHTML = SCAN_HISTORY.slice(0, 5).map(function (s) {
      return '<tr><td>' + esc(s.target) + '</td><td><span class="pill">' + s.profile + '</span></td>' +
        '<td><span class="status-badge completed">' + s.status + '</span></td><td>' + s.findings + '</td><td>' + s.finished + '</td></tr>';
    }).join('');

    var top = FINDINGS.slice().sort(function (a, b) { return b.risk_score - a.risk_score; }).slice(0, 6);
    $('#top-findings-table tbody').innerHTML = top.map(function (fnd) {
      return '<tr><td>' + sevBadge(fnd.severity) + '</td><td><code>' + fnd.type + '</code></td><td>' + fnd.cwe + '</td>' +
        '<td>' + esc(shortEndpoint(fnd.endpoint)) + '</td><td>' + fnd.risk_score + '</td></tr>';
    }).join('');

    var gatedCount = MODULES.filter(function (m) { return m.gated; }).length;
    var onCount = MODULES.length - gatedCount;
    $('#coverage-on').style.width = pct(onCount / MODULES.length);
    $('#coverage-off').style.width = pct(gatedCount / MODULES.length);
    $('#coverage-on-count').textContent = onCount;
    $('#coverage-off-count').textContent = gatedCount;
  }

  function shortEndpoint(url) { return url.replace(/^https?:\/\/[^/]+/, '') || '/'; }

  /* =========================================================================
     ATTACK SURFACE
     ========================================================================= */
  function renderGraph() {
    var svg = $('#graph-svg');
    var edges = GRAPH.nodes.filter(function (n) { return n.parent; }).map(function (n) {
      var p = GRAPH.byId[n.parent];
      return '<line class="graph-edge" x1="' + p.x + '" y1="' + p.y + '" x2="' + n.x + '" y2="' + n.y + '"/>';
    }).join('');

    var nodeEls = GRAPH.nodes.map(function (n) {
      var sev = highestSeverityAt(n.id);
      var fill = n.type === 'target' ? 'var(--orange)' : sev ? SEV_COLOR[sev] : 'var(--border-strong)';
      var fillOpacity = n.type === 'endpoint' ? '0.22' : '0.3';
      var stroke = n.type === 'target' ? 'var(--orange)' : sev ? SEV_COLOR[sev] : 'var(--muted)';
      var labelY = n.y + n.r + 13;
      return '<g class="graph-node" data-node="' + n.id + '">' +
        '<circle cx="' + n.x + '" cy="' + n.y + '" r="' + n.r + '" fill="' + fill + '" fill-opacity="' + fillOpacity + '" stroke="' + stroke + '"/>' +
        '<text x="' + n.x + '" y="' + labelY + '" text-anchor="middle">' + esc(n.label) + '</text>' +
        '</g>';
    }).join('');

    svg.innerHTML = edges + nodeEls;
    $all('.graph-node', svg).forEach(function (g) {
      g.addEventListener('click', function () { selectGraphNode(g.getAttribute('data-node')); });
    });
  }

  function selectGraphNode(id) {
    $all('.graph-node').forEach(function (g) { g.classList.toggle('selected', g.getAttribute('data-node') === id); });
    var n = GRAPH.byId[id];
    var body = $('#node-detail-body');
    if (!n) { body.innerHTML = '<p class="empty-hint">Select a node on the graph to inspect it.</p>'; return; }

    if (n.type === 'target') {
      var hostCount = GRAPH.nodes.filter(function (x) { return x.parent === 'target'; }).length;
      var epCount = GRAPH.nodes.filter(function (x) { return x.type === 'endpoint'; }).length;
      body.innerHTML = '<dl><dt>Host</dt><dd>' + n.label + '</dd><dt>Role</dt><dd>Scope target (BugPilot lab app)</dd>' +
        '<dt>Hosts/services</dt><dd>' + hostCount + '</dd><dt>Endpoints</dt><dd>' + epCount + '</dd>' +
        '<dt>Findings</dt><dd>' + FINDINGS.length + ' (' + highestSeverityAt('target') + ' max)</dd></dl>';
      return;
    }
    if (n.type === 'host') {
      var children = GRAPH.nodes.filter(function (x) { return x.parent === n.id; });
      var findingsHtml = children.map(function (c) {
        if (!c.module) return '';
        var fnd = FINDINGS.filter(function (x) { return x.module === c.module; })[0];
        if (!fnd) return '';
        return '<div>' + sevBadge(fnd.severity) + ' <code>' + c.label + '</code> — ' + fnd.type + (fnd.gated ? ' <span class="pill gated">gated</span>' : '') + '</div>';
      }).join('');
      body.innerHTML = '<dl><dt>Asset</dt><dd>' + n.label + '</dd><dt>Type</dt><dd>' + n.detail.kind + '</dd>' +
        '<dt>Discovered via</dt><dd>' + n.detail.discovered + '</dd><dt>Open services</dt><dd>' + n.detail.ports + '</dd>' +
        '<dt>Endpoints</dt><dd>' + children.length + '</dd></dl>' +
        '<div class="node-findings-list">' + findingsHtml + '</div>';
      return;
    }
    // endpoint
    var fnd2 = n.module ? FINDINGS.filter(function (x) { return x.module === n.module; })[0] : null;
    body.innerHTML = '<dl><dt>Path</dt><dd><code>' + n.label + '</code></dd><dt>Method</dt><dd>' + (n.method || 'GET') + '</dd>' +
      '<dt>Discovered via</dt><dd>' + n.via + '</dd>' +
      '<dt>Finding</dt><dd>' + (fnd2 ? fnd2.type + ' (' + fnd2.severity + (fnd2.gated ? ', confidence-gated' : '') + ')' : 'none') + '</dd></dl>' +
      (fnd2 ? '<div class="node-findings-list"><a href="#findings" data-view-link="findings" data-jump="' + fnd2.id + '">View in Vulnerability Findings →</a></div>' : '');
    var jumpLink = $('[data-jump]', body);
    if (jumpLink) jumpLink.addEventListener('click', function (e) {
      e.preventDefault(); showView('findings');
      setTimeout(function () { expandFinding(jumpLink.getAttribute('data-jump')); }, 50);
    });
  }

  function renderAssetTable() {
    $('#asset-table tbody').innerHTML = ASSET_INVENTORY.map(function (a) {
      return '<tr><td>' + esc(a.asset) + '</td><td><span class="pill">' + a.type + '</span></td><td>' + esc(a.via) + '</td>' +
        '<td>' + a.endpoints + '</td><td>' + a.findings + '</td><td>' + sevBadge(a.sev) + '</td></tr>';
    }).join('');
  }

  /* =========================================================================
     PENTEST SCANS
     ========================================================================= */
  var selectedScanId = null;

  function renderScanHistory() {
    $('#scan-history-table tbody').innerHTML = SCAN_HISTORY.map(function (s) {
      var sel = s.id === selectedScanId ? ' selected-row' : '';
      return '<tr class="' + sel.trim() + '" data-scan="' + s.id + '"><td><code>' + s.id + '</code></td><td>' + esc(s.target) + '</td>' +
        '<td><span class="pill">' + s.cmd + '</span></td><td><span class="pill">' + s.profile + '</span></td>' +
        '<td><span class="status-badge ' + s.status + '">' + s.status + '</span></td><td>' + s.findings + '</td><td>' + s.finished + '</td></tr>';
    }).join('');
    $all('#scan-history-table tbody tr').forEach(function (tr) {
      tr.addEventListener('click', function () { selectScan(tr.getAttribute('data-scan')); });
    });
    if (!selectedScanId && SCAN_HISTORY.length) selectScan(SCAN_HISTORY[0].id);
  }

  function selectScan(id) {
    selectedScanId = id;
    $all('#scan-history-table tbody tr').forEach(function (tr) { tr.classList.toggle('selected-row', tr.getAttribute('data-scan') === id); });
    var s = SCAN_HISTORY.filter(function (x) { return x.id === id; })[0];
    if (!s) return;
    $('#scan-detail-title').textContent = s.id + ' — ' + s.target;
    renderPhaseList(s.cmd, PHASES_BY_CMD[s.cmd].length);
    $('#scan-term-body').innerHTML = s.log.map(function (l) { return '<div class="tl-' + l.c + '">' + esc(l.t) + '</div>'; }).join('');
  }

  function renderPhaseList(cmd, doneCount) {
    var phases = PHASES_BY_CMD[cmd] || PHASES_BY_CMD.scan;
    $('#scan-phase-list').innerHTML = phases.map(function (p, i) {
      var cls = i < doneCount ? 'done' : i === doneCount ? 'active' : '';
      return '<div class="phase-item ' + cls + '"><span class="phase-dot"></span>' + p + '</div>';
    }).join('');
  }

  function renderModuleChipGrid(profile) {
    var active = profileModules(profile || 'full');
    $('#module-chip-grid').innerHTML = MODULES.map(function (m) {
      var on = active.indexOf(m.name) !== -1;
      return '<div class="module-chip' + (on ? '' : ' dimmed') + '">' +
        '<div><span class="mc-name">' + m.name + '</span><span class="mc-desc">' + esc(m.desc) + '</span></div>' +
        (m.gated ? '<span class="pill gated">gated</span>' : '<span class="pill">' + m.cwe + '</span>') +
        '</div>';
    }).join('');
  }

  function wireScansView() {
    $all('#profile-switch .profile-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        $all('#profile-switch .profile-btn').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        renderModuleChipGrid(btn.getAttribute('data-profile'));
      });
    });
  }

  /* ---- simulated "new scan" run ---- */
  var scanCounter = 1043;
  function runSimulatedScan(targetLabel, profile, cmd) {
    var id = 'SCAN-' + (scanCounter++);
    var phases = PHASES_BY_CMD[cmd];
    var mods = profileModules(profile);
    var count = FINDINGS.filter(function (fnd) { return mods.indexOf(fnd.module) !== -1; }).length;
    var entry = { id: id, target: targetLabel, cmd: cmd, profile: profile, status: 'running', findings: 0, finished: '—', log: [] };
    SCAN_HISTORY.unshift(entry);
    selectedScanId = id;
    renderScanHistory();
    showView('scans');
    $('#scan-detail-title').textContent = id + ' — ' + targetLabel + ' (running…)';
    $('#scan-term-body').innerHTML = '';

    var fullLog = scanLog(profile, cmd);
    var step = 0;
    var timer = setInterval(function () {
      if (step < phases.length) {
        renderPhaseList(cmd, step);
      }
      if (step < fullLog.length) {
        var line = fullLog[step];
        var div = document.createElement('div');
        div.className = 'tl-' + line.c;
        div.textContent = line.t;
        $('#scan-term-body').appendChild(div);
        $('#scan-term-body').scrollTop = $('#scan-term-body').scrollHeight;
      }
      step++;
      if (step > Math.max(phases.length, fullLog.length)) {
        clearInterval(timer);
        entry.status = 'completed';
        entry.findings = count;
        entry.finished = 'just now';
        entry.log = fullLog;
        renderPhaseList(cmd, phases.length);
        renderScanHistory();
        selectScan(id);
      }
    }, 450);
  }

  /* =========================================================================
     VULNERABILITY FINDINGS
     ========================================================================= */
  var findingsFilter = { search: '', sev: { critical: true, high: true, medium: true, low: true }, minConf: 0, grouped: false };
  var expandedId = null;

  function filteredFindings() {
    var q = findingsFilter.search.toLowerCase();
    return FINDINGS.filter(function (fnd) {
      if (!findingsFilter.sev[fnd.severity]) return false;
      if (fnd.confidence < findingsFilter.minConf) return false;
      if (!q) return true;
      return (fnd.type + ' ' + fnd.endpoint + ' ' + fnd.cwe).toLowerCase().indexOf(q) !== -1;
    });
  }

  function renderFindings() {
    var list = filteredFindings();
    $('#findings-count').textContent = list.length + ' / ' + FINDINGS.length + ' findings';

    if (findingsFilter.grouped) {
      $('#findings-flat-wrap').classList.add('hidden');
      $('#findings-grouped-wrap').classList.remove('hidden');
      renderGroupedFindings(list);
    } else {
      $('#findings-flat-wrap').classList.remove('hidden');
      $('#findings-grouped-wrap').classList.add('hidden');
      renderFlatFindings(list);
    }
  }

  function renderFlatFindings(list) {
    var rows = [];
    list.forEach(function (fnd) {
      rows.push(findingRowHtml(fnd));
      if (fnd.id === expandedId) rows.push(findingDetailRowHtml(fnd));
    });
    $('#findings-tbody').innerHTML = rows.join('');
    wireFindingRows();
  }

  function findingRowHtml(fnd) {
    var expand = fnd.id === expandedId ? '▾' : '▸';
    return '<tr class="finding-row" data-finding="' + fnd.id + '"><td class="expand-cell">' + expand + '</td>' +
      '<td>' + sevBadge(fnd.severity) + '</td><td><code>' + fnd.type + '</code>' + (fnd.tag === 'real capture' ? ' <span class="sample-pill" title="Captured from a real authorized scan run against the bundled lab app">real capture</span>' : '') + '</td>' +
      '<td>' + fnd.cwe + '</td><td>' + esc(shortEndpoint(fnd.endpoint)) + '</td>' +
      '<td>' + Math.round(fnd.confidence * 100) + '%' + (fnd.gated ? ' <span class="pill gated">gated</span>' : '') + '</td>' +
      '<td>' + fnd.risk_score + ' <span class="pill">' + fnd.risk_rating + '</span></td>' +
      '<td>' + (fnd.reproduced ? '<span class="status-badge reproduced">reproduced</span>' : '<span class="status-badge gated">unconfirmed</span>') + '</td></tr>';
  }

  function findingDetailRowHtml(fnd) {
    return '<tr class="detail-row"><td colspan="8"><div class="finding-detail">' +
      '<div class="fd-col"><h4>Evidence</h4><div class="evidence-block">' + esc(fnd.evidence) + '</div>' +
      '<h4 style="margin-top:12px;">Reproduction</h4><div class="evidence-block">' + esc(reproCurl(fnd)) + '</div>' +
      (fnd.gated ? '<p style="margin-top:8px;"><span class="pill gated">confidence-gated</span> below the default <code>min_confidence 0.6</code> — hidden from the default report, shown here for demonstration.</p>' : '') +
      '</div>' +
      '<div class="fd-col"><h4>Mitigation</h4><p>' + esc(fnd.mitigation) + '</p>' +
      '<h4>Risk score</h4><p>' + fnd.risk_score + '/100 — <strong>' + fnd.risk_rating + '</strong> ' +
      '(severity base × 0.6 + confidence × 0.25 + evidence weight × 0.15 + endpoint sensitivity)</p>' +
      '<div class="inspector"><div class="inspector-col"><div class="inspector-head"><span>Request</span><span>' + fnd.method + '</span></div>' +
      '<pre>' + esc(fnd.method + ' ' + fnd.endpoint + '\n\nPayload: ' + fnd.payload) + '</pre></div>' +
      '<div class="inspector-col"><div class="inspector-head"><span>Response</span><span class="status-chip ' + statusClass(fnd.target_response.status_code) + '">' + fnd.target_response.status_code + '</span></div>' +
      '<pre>' + esc('Content-Type: ' + fnd.target_response.content_type + '\nServer: ' + fnd.target_response.server + '\nContent-Length: ' + fnd.target_response.content_length) + '</pre></div></div>' +
      '</div></div></td></tr>';
  }
  function statusClass(code) { return code < 300 ? 'c2' : code < 500 ? 'c4' : 'c5'; }

  function renderGroupedFindings(list) {
    var groups = {};
    list.forEach(function (fnd) { (groups[fnd.cwe] = groups[fnd.cwe] || []).push(fnd); });
    var html = Object.keys(groups).sort().map(function (cwe) {
      var items = groups[cwe];
      var rows = items.map(function (fnd) {
        return '<table class="data-table expandable"><tbody>' + findingRowHtml(fnd) + (fnd.id === expandedId ? findingDetailRowHtml(fnd) : '') + '</tbody></table>';
      }).join('');
      return '<div class="cwe-group"><div class="cwe-group-head"><h4>' + cwe + ' — ' + esc(CWE_NAMES[cwe] || '') + '</h4><span class="cwe-group-count">' + items.length + '</span></div>' + rows + '</div>';
    }).join('');
    $('#findings-grouped-wrap').innerHTML = html;
    wireFindingRows();
  }

  function wireFindingRows() {
    $all('.finding-row').forEach(function (tr) {
      tr.addEventListener('click', function () { expandFinding(tr.getAttribute('data-finding')); });
    });
  }

  function expandFinding(id) {
    expandedId = expandedId === id ? null : id;
    renderFindings();
  }

  function wireFindingsToolbar() {
    $('#findings-search').addEventListener('input', function (e) { findingsFilter.search = e.target.value; renderFindings(); });
    $all('.sev-chip').forEach(function (chip) {
      chip.addEventListener('click', function () {
        var sev = chip.getAttribute('data-sev');
        findingsFilter.sev[sev] = !findingsFilter.sev[sev];
        chip.classList.toggle('active', findingsFilter.sev[sev]);
        renderFindings();
      });
    });
    $('#confidence-range').addEventListener('input', function (e) {
      findingsFilter.minConf = parseFloat(e.target.value);
      $('#confidence-val').textContent = findingsFilter.minConf.toFixed(2);
      renderFindings();
    });
    $('#group-by-cwe').addEventListener('change', function (e) { findingsFilter.grouped = e.target.checked; renderFindings(); });
  }

  /* =========================================================================
     API SECURITY
     ========================================================================= */
  function renderApiSecurity() {
    $('#openapi-list').innerHTML = OPENAPI.paths.map(function (p) {
      return '<details class="openapi-endpoint"><summary><span class="method-badge ' + p.method.split('/')[0].toLowerCase() + '">' + p.method + '</span>' +
        '<span class="op-path">' + OPENAPI.server + p.path + '</span><span class="op-summary">' + esc(p.summary) + '</span></summary>' +
        '<div class="op-body">Parameters: ' + (p.params.length ? p.params.map(function (x) { return '<code>' + x + '</code>'; }).join(', ') : '<code>none</code>') +
        '<div class="op-params">Imported from <code>sample/openapi_sample.json</code> as a discovery source alongside crawling.</div></div></details>';
    }).join('');

    $('#auth-flow').innerHTML = [
      '1. POST credentials to <code>login_url</code> (<code>config/auth.yaml</code>)',
      '2. Check response body for <code>success_indicator</code> — fails closed if absent',
      '3. Session cookies / bearer token attached to every subsequent request',
      '4. Optional <code>secondary</code> identity for cross-tenant authorization comparisons (parsed, not yet consumed by any module — see Roadmap)'
    ].map(function (t, i) { return '<div class="auth-step"><span class="as-num">' + (i + 1) + '</span><span>' + t + '</span></div>'; }).join('');

    $('#auth-yaml-snippet').textContent =
      'login_url: "http://127.0.0.1:5000/login"\nmethod: "POST"\nusername_field: "username"\npassword_field: "password"\nsuccess_indicator: "Login submitted"\nsecondary:\n  enabled: false';

    var authz = FINDINGS.filter(function (fnd) { return ['idor', 'bfla', 'auth_bypass'].indexOf(fnd.module) !== -1; });
    $('#authz-findings-table tbody').innerHTML = authz.map(function (fnd) {
      return '<tr><td><code>' + fnd.module + '</code>' + (fnd.gated ? ' <span class="pill gated">gated</span>' : '') + '</td>' +
        '<td>' + (fnd.module === 'idor' ? 'BOLA / sequential-ID authorization' : fnd.module === 'bfla' ? 'Function-level authorization' : 'Missing access control') + '</td>' +
        '<td>' + esc(shortEndpoint(fnd.endpoint)) + '</td><td>' + Math.round(fnd.confidence * 100) + '%</td><td>' + esc(fnd.evidence) + '</td></tr>';
    }).join('');

    var apiMods = MODULES.filter(function (m) { return API_PROFILE_MODULES.indexOf(m.name) !== -1; });
    $('#api-breakdown').innerHTML = apiMods.map(function (m) {
      var fnd = FINDINGS.filter(function (x) { return x.module === m.name; })[0];
      var score = fnd ? fnd.risk_score : 0;
      return '<div class="breakdown-row"><span class="br-label">' + m.name + '</span>' +
        '<div class="br-bar-wrap"><div class="br-bar" style="width:' + score + '%"></div></div><span class="br-count">' + score + '</span></div>';
    }).join('');
  }

  /* =========================================================================
     RESEARCH & REPORTS
     ========================================================================= */
  function renderReports() {
    var counts = { new: 0, resolved: 0, persisting: 0 };
    DIFF.rows.forEach(function (r) { counts[r.status]++; });
    var newHigh = DIFF.rows.some(function (r) { return r.status === 'new' && (r.severity === 'critical' || r.severity === 'high'); });
    $('#diff-summary').innerHTML =
      '<div class="diff-chip new">' + counts.new + ' new</div>' +
      '<div class="diff-chip resolved">' + counts.resolved + ' resolved</div>' +
      '<div class="diff-chip persisting">' + counts.persisting + ' persisting</div>' +
      '<div class="diff-chip ci">--fail-on-new-findings → exit 2 (' + (newHigh ? 'would fail' : 'would pass') + ')</div>';
    $('#diff-table tbody').innerHTML = DIFF.rows.map(function (r) {
      return '<tr><td><span class="pill ' + (r.status === 'new' ? 'gated' : '') + '">' + r.status + '</span></td><td><code>' + r.type + '</code></td>' +
        '<td>' + sevBadge(r.severity) + '</td><td>' + esc(r.endpoint) + '</td></tr>';
    }).join('');

    $('#intel-table tbody').innerHTML = CVE_INTEL.map(function (c) {
      return '<tr><td><code>' + c.banner + '</code></td><td><a href="https://nvd.nist.gov/vuln/detail/' + c.cve + '" target="_blank" rel="noopener">' + c.cve + '</a></td>' +
        '<td>' + c.cvss + '</td><td>' + c.epss + '</td><td>' + (c.kev ? '<span class="sev-badge high">yes</span>' : '<span class="pill">no</span>') + '</td><td>' + c.snapshot + '</td></tr>';
    }).join('');

    wireFormatSwitch();
    renderReportPreview('markdown');
  }

  function wireFormatSwitch() {
    $all('#format-switch .format-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        $all('#format-switch .format-btn').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        renderReportPreview(btn.getAttribute('data-format'));
      });
    });
  }

  function renderReportPreview(format) {
    var top = FINDINGS.slice().sort(function (a, b) { return b.risk_score - a.risk_score; }).slice(0, 3);
    var body;
    if (format === 'markdown') {
      body = '# BugPilot findings report\n\nTarget: 127.0.0.1:5000\nGenerated: 2026-11-29 14:02 (sample)\n\n' + top.map(function (fnd) {
        return '## ' + fnd.type + ' — ' + fnd.severity + ' (risk ' + fnd.risk_score + '/100)\n\n' +
          '- **CWE**: ' + fnd.cwe + ' ' + CWE_NAMES[fnd.cwe] + '\n- **Endpoint**: `' + fnd.endpoint + '`\n' +
          '- **Confidence**: ' + fnd.confidence + '\n- **Reproduced**: ' + fnd.reproduced + '\n' +
          '- **Reproduce**: `' + reproCurl(fnd) + '`\n- **Mitigation**: ' + fnd.mitigation + '\n';
      }).join('\n');
    } else if (format === 'json') {
      body = JSON.stringify({ target: '127.0.0.1:5000', generated: '2026-11-29T14:02:00Z', findings: top.map(function (fnd) {
        return { type: fnd.type, cwe: fnd.cwe, severity: fnd.severity, confidence: fnd.confidence, endpoint: fnd.endpoint, risk_score: fnd.risk_score, reproduced: fnd.reproduced, mitigation: fnd.mitigation };
      }) }, null, 2);
    } else {
      body = JSON.stringify({
        '$schema': 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [{ tool: { driver: { name: 'BugPilot', informationUri: 'https://github.com/imharshitaa/bugpilot', rules: top.map(function (fnd) { return { id: fnd.cwe, name: fnd.type }; }) } },
          results: top.map(function (fnd) {
            return { ruleId: fnd.cwe, level: fnd.severity === 'critical' || fnd.severity === 'high' ? 'error' : 'warning', message: { text: fnd.type + ' at ' + fnd.endpoint }, locations: [{ physicalLocation: { artifactLocation: { uri: fnd.endpoint } } }] };
          }) }]
      }, null, 2);
    }
    $('#report-preview-body').textContent = body;
  }

  /* =========================================================================
     NEW SCAN MODAL
     ========================================================================= */
  function wireNewScanModal() {
    var overlay = $('#new-scan-overlay');
    var modalProfile = 'full', modalCmd = 'scan';

    function populateTargets(select) {
      select.innerHTML = TARGETS.map(function (t) { return '<option value="' + t.id + '">' + esc(t.label) + '</option>'; }).join('');
    }
    populateTargets($('#modal-target-select'));
    populateTargets($('#target-select'));

    function open() { overlay.classList.remove('hidden'); updateHint(); }
    function close() { overlay.classList.add('hidden'); }
    function updateHint() {
      var hint = { scan: 'Discovery + detection modules only.', test: 'Adds reproducibility revalidation on top of scan.', exploit: 'Adds isolated lab validation on top of test.' }[modalCmd];
      $('#modal-cmd-hint').textContent = hint;
    }

    $('#new-scan-btn').addEventListener('click', open);
    $('#new-scan-close').addEventListener('click', close);
    $('#new-scan-cancel').addEventListener('click', close);
    overlay.addEventListener('click', function (e) { if (e.target === overlay) close(); });

    $all('#modal-profile-switch .profile-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        $all('#modal-profile-switch .profile-btn').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active'); modalProfile = btn.getAttribute('data-profile');
      });
    });
    $all('#modal-command-switch .profile-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        $all('#modal-command-switch .profile-btn').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active'); modalCmd = btn.getAttribute('data-cmd'); updateHint();
      });
    });

    $('#new-scan-run').addEventListener('click', function () {
      var sel = $('#modal-target-select');
      var t = TARGETS.filter(function (x) { return x.id === sel.value; })[0] || TARGETS[0];
      close();
      runSimulatedScan(t.host, modalProfile, modalCmd);
    });
  }

  /* =========================================================================
     TERMINAL MODAL (adapted simulated terminal — scan/crawl/recon/test/exploit)
     ========================================================================= */
  var SAMPLE_URLS = ['http://127.0.0.1:5000', 'http://testphp.vulnweb.com', 'http://demo.testfire.net'];

  function wireTerminal() {
    var overlay = $('#terminal-overlay');
    $('#open-terminal-btn').addEventListener('click', function () { overlay.classList.remove('hidden'); $('#term-input').focus(); });
    $('#terminal-close').addEventListener('click', function () { overlay.classList.add('hidden'); });
    overlay.addEventListener('click', function (e) { if (e.target === overlay) overlay.classList.add('hidden'); });

    var out = $('#term-output');
    var input = $('#term-input');
    printLine('BugPilot simulated terminal. Type "help" to see available commands.', 'dim');

    input.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter') return;
      var cmd = input.value.trim();
      if (!cmd) return;
      printLine('>>> ' + cmd, '');
      input.value = '';
      handleCommand(cmd);
    });

    function printLine(text, cls) {
      var div = document.createElement('div');
      if (cls) div.className = 'tl-' + cls;
      div.textContent = text;
      out.appendChild(div);
      out.scrollTop = out.scrollHeight;
    }

    function handleCommand(raw) {
      var parts = raw.split(/\s+/);
      var verb = parts[0].toLowerCase();
      if (verb === 'bugpilot') { parts.shift(); verb = (parts[0] || '').toLowerCase(); }

      if (verb === 'help') {
        ['scan <url> — discovery + detection modules', 'crawl <url> — endpoint discovery only', 'recon <url> — headers/banner analysis',
          'test <url> — scan + revalidate reproducibility', 'exploit <url> — test + isolated lab validation',
          'list-modules — show all 19 detection modules', 'clear — clear the terminal'].forEach(function (l) { printLine('  ' + l, 'dim'); });
        return;
      }
      if (verb === 'clear') { out.innerHTML = ''; return; }
      if (verb === 'list-modules') {
        MODULES.forEach(function (m) { printLine(m.name + '  ' + m.cwe + '  confidence=' + m.confidence + (m.gated ? '  [gated]' : ''), m.gated ? 'warn' : 'ok'); });
        return;
      }
      if (['scan', 'crawl', 'recon', 'test', 'exploit'].indexOf(verb) !== -1) {
        var url = parts[1] || SAMPLE_URLS[0];
        simulateCommand(verb, url, printLine);
        return;
      }
      printLine('Unknown command. Type "help".', 'warn');
    }
  }

  function simulateCommand(verb, url, printLine) {
    printLine('[authorize] ' + url + ' — in scope, SSRF guard armed', 'ok');
    if (verb === 'recon') { printLine('[recon] Server: Werkzeug/2.2 Python/3.11', 'dim'); printLine('[recon] missing headers: Content-Security-Policy, X-Frame-Options', 'warn'); return; }
    if (verb === 'crawl') { printLine('[crawl] discovered 5 endpoints: / /search /login /account /files', 'ok'); return; }
    printLine('[recon] fetching headers, banner fingerprint…', 'dim');
    printLine('[discover] crawl + OpenAPI import complete', 'ok');
    printLine('[detect] running 19 modules…', 'dim');
    var count = verb === 'test' || verb === 'exploit' ? 7 : 19;
    if (verb === 'test' || verb === 'exploit') printLine('[revalidate] confirming reproducibility…', 'dim');
    if (verb === 'exploit') printLine('[lab-validate] isolated validation against lab app…', 'dim');
    printLine('[report] ' + count + ' findings written to findings.json, report.md, results.sarif', 'ok');
  }

  /* =========================================================================
     INIT
     ========================================================================= */
  function init() {
    wireNav();
    renderDashboard();
    renderGraph();
    renderAssetTable();
    selectGraphNode(null);
    renderScanHistory();
    renderModuleChipGrid('full');
    wireScansView();
    renderFindings();
    wireFindingsToolbar();
    renderApiSecurity();
    renderReports();
    wireNewScanModal();
    wireTerminal();

    var initial = location.hash.slice(1);
    showView(initial || 'dashboard');
  }

  document.addEventListener('DOMContentLoaded', init);
})();
