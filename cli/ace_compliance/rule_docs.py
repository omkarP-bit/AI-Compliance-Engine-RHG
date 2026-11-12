"""Human-readable documentation for ``ace explain <RULE_ID>``.

This catalog is intentionally CLI-side: the published wheel does not ship the
server's Rego bundles or regex scanner. Unknown rule ids still get a useful,
generic explanation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class RuleDoc:
    rule_id: str
    title: str
    severity: str
    why: str
    example: str
    fix: str
    suppress: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def _doc(rule_id: str, severity: str, title: str, why: str, example: str, fix: str) -> RuleDoc:
    return RuleDoc(
        rule_id=rule_id,
        title=title,
        severity=severity,
        why=why,
        example=example,
        fix=fix,
        suppress=(
            f"Add `{rule_id}` to `.ace.yml` (optionally scoped to a file):\n"
            f"    ace ignore {rule_id} --file path/to/file --reason \"why this is safe\""
        ),
    )


_DOCS: dict[str, RuleDoc] = {}


def _add(*docs: RuleDoc) -> None:
    for doc in docs:
        _DOCS[doc.rule_id] = doc


_add(
    # Secrets
    _doc("API-SEC-001", "HIGH", "Hardcoded secret detected",
         "A secret such as an AWS key or private key is assigned a literal value.",
         'AWS_SECRET_ACCESS_KEY = "abc123..."',
         "Load the secret from an environment variable or a secret manager."),
    _doc("API-SEC-002", "HIGH", "Hardcoded password detected",
         "A password is embedded in source instead of being supplied at runtime.",
         'password = "hunter2"',
         "Use a secret manager, environment variable, or hashed credential store."),
    _doc("API-SEC-003", "HIGH", "Hardcoded API key/token detected",
         "An API key or token is committed as a string literal.",
         'api_key = "sk_live_..."',
         "Rotate the key and load it from secure configuration."),
    _doc("API-SEC-004", "HIGH", "Hardcoded Bearer token detected",
         "A bearer token literal is present in source.",
         'headers = {"Authorization": "Bearer eyJ..."}',
         "Read the token at runtime; never commit it."),
    # SQL
    _doc("API-SEC-010", "HIGH", "Potential SQL string concatenation/interpolation",
         "A query is assembled from strings or interpolation, so user input can change SQL syntax.",
         'cursor.execute("SELECT * FROM users WHERE id = " + user_id)',
         "Use bound parameters (`?` or `$1`) and pass values separately."),
    _doc("API-SEC-011", "HIGH", "SQL query built via string concatenation",
         "The query argument is built with `+`, making injection possible.",
         'cursor.execute("SELECT * FROM t WHERE name = \'" + name + "\'")',
         "Use parameterized queries/prepared statements."),
    _doc("API-SEC-012", "HIGH", "Dynamic SQL construction detected",
         "A `WHERE` clause is built dynamically with concatenation.",
         'query = "WHERE id = " + request.args["id"]',
         "Bind the value as a parameter instead of appending it."),
    _doc("API-SEC-013", "HIGH", "MongoDB $where operator usage",
         "`$where` evaluates JavaScript supplied to the database and is injection-prone.",
         'db.users.find({"$where": "this.name == \\"" + name + "\\""})',
         "Use regular query operators or parameterized expressions."),
    _doc("API-SEC-014", "HIGH", "NoSQL query with string interpolation",
         "A NoSQL filter is built from interpolated user input.",
         'db.users.find({name: `${req.body.name}`})',
         "Pass values as query operands; do not interpolate strings."),
    # Command execution
    _doc("API-SEC-020", "HIGH", "Use of eval() is dangerous",
         "`eval` executes arbitrary code and is almost never safe with external input.",
         'eval(req.body.expression)',
         "Replace eval with an explicit parser/allowlist."),
    _doc("API-SEC-021", "HIGH", "Command execution / SQL exec with unsafe construction",
         "ACE flags Go `os/exec` calls (`exec.Command`, `exec.CommandContext`) and SQL "
         "`Exec`/`Query` calls whose query text is concatenated or built with "
         "`fmt.Sprintf`. Parameterized calls such as `db.Exec(ctx, query, $1)` are "
         "not shell execution and are intentionally not flagged.",
         'exec.Command("sh", "-c", userInput)   // flagged\n'
         'p.db.Exec(ctx, "UPDATE t SET x=$1 WHERE id=$2", x, id) // not flagged',
         "Prefer argument lists over a shell, and bound parameters over string "
         "concatenation. If this is a parameterized query, suppress the rule for "
         "that file."),
    _doc("API-SEC-022", "CRITICAL", "subprocess with shell=True enables command injection",
         "`shell=True` lets user input be interpreted by a shell.",
         'subprocess.run("rm -rf " + path, shell=True)',
         "Pass an argument list and keep `shell=False`."),
    _doc("API-SEC-023", "HIGH", "os.system() usage - command injection risk",
         "`os.system` invokes a shell and cannot separate arguments safely.",
         'os.system("convert " + filename)',
         "Use `subprocess.run([...])` with an argument list."),
    _doc("API-SEC-024", "HIGH", "Node child_process.exec with potential shell injection",
         "`child_process.exec` runs a shell command built from a string.",
         'child_process.exec("ls " + dir)',
         "Use `execFile`/`spawn` with an argument array."),
    _doc("API-SEC-025", "MEDIUM", "Potential unsafe command execution",
         "A process launch appears to pass arguments as a single string.",
         'spawn("sh " + command)',
         "Pass the executable and arguments as separate array entries."),
    # Crypto
    _doc("API-SEC-030", "MEDIUM", "Weak hash algorithm (MD5/SHA1)",
         "MD5/SHA-1 are broken for security-sensitive hashing.",
         'hashlib.md5(password).hexdigest()',
         "Use SHA-256 or better, and a password hash such as Argon2/bcrypt."),
    _doc("API-SEC-031", "MEDIUM", "Weak hash algorithm in Node",
         "Node's crypto API is used with MD5/SHA-1.",
         'crypto.createHash("md5")',
         "Use `sha256` or stronger."),
    _doc("API-SEC-032", "MEDIUM", "Weak hash in Java",
         "Java `MessageDigest` is requested with MD5/SHA-1.",
         'MessageDigest.getInstance("MD5")',
         "Use SHA-256 or stronger."),
    _doc("API-SEC-033", "MEDIUM", "Weak hash in CryptoJS",
         "CryptoJS MD5/SHA1 is used for a security value.",
         "CryptoJS.MD5(value)",
         "Use CryptoJS.SHA256 or a password-specific KDF."),
    # Debug
    _doc("API-SEC-040", "MEDIUM", "Debug mode enabled in production",
         "The app is started with debug mode, exposing stack traces and an interactive debugger.",
         "app.run(debug=True)",
         "Disable debug outside local development."),
    _doc("API-SEC-041", "MEDIUM", "DEBUG=True in configuration",
         "A debug flag is hard-coded on.",
         "DEBUG = True",
         "Read the flag from configuration and default it to false."),
    _doc("API-SEC-042", "MEDIUM", "Flask app.debug enabled",
         "Flask debug mode is enabled explicitly.",
         "app.debug = True",
         "Disable it; use a proper logger for diagnostics."),
    # CORS
    _doc("API-SEC-050", "MEDIUM", "CORS allows all origins (*)",
         "A wildcard CORS origin lets any site call the API with a browser session.",
         'Access-Control-Allow-Origin: "*"',
         "Allowlist explicit trusted origins."),
    _doc("API-SEC-051", "MEDIUM", "CORS wildcard origin",
         "The CORS middleware is configured with `origin: '*'`.",
         "cors({origin: '*'})",
         "List trusted origins instead of a wildcard."),
    _doc("API-SEC-052", "MEDIUM", "CORS enabled with default (permissive) settings",
         "CORS is mounted without an explicit origin policy.",
         "app.use(cors())",
         "Configure the allowed origins and methods explicitly."),
    # JWT
    _doc("API-SEC-060", "CRITICAL", "JWT verification disabled",
         "A JWT is decoded without verifying its signature.",
         'jwt.decode(token, verify=False)',
         "Always verify the signature and claims."),
    _doc("API-SEC-061", "CRITICAL", "JWT 'none' algorithm allowed",
         "The `none` algorithm accepts unsigned tokens.",
         'algorithms = ["none"]',
         "Reject `none`; allow only strong algorithms such as RS256."),
    _doc("API-SEC-062", "CRITICAL", "JWT signed with 'none' algorithm",
         "A token is signed using the `none` algorithm.",
         'jwt.sign(payload, key, {algorithm: "none"})',
         "Sign with a real key and a strong algorithm."),
    _doc("API-SEC-063", "CRITICAL", "JWT verification bypassed",
         "Verification is explicitly switched off in the JWT options.",
         'jwt.verify(token, key, {verify: false})',
         "Never disable verification in production."),
    # Paths
    _doc("API-SEC-070", "HIGH", "File open with potentially user-controlled path",
         "A file path comes from request data, enabling path traversal.",
         'open(request.args["file"])',
         "Resolve against a fixed root and validate an allowlist."),
    _doc("API-SEC-071", "HIGH", "Untrusted input in file read (potential path traversal)",
         "`fs.readFile` is called with request-derived input.",
         "fs.readFile(req.query.path, ...)",
         "Normalize and constrain the path to a trusted directory."),
    _doc("API-SEC-072", "HIGH", "Untrusted input in file write",
         "A write target comes from request data.",
         "fs.writeFile(req.body.path, data)",
         "Use a server-side path map, never a client-supplied path."),
    _doc("API-SEC-073", "HIGH", "Potential path traversal in sendFile",
         "`sendFile` receives a request-derived path.",
         "res.sendFile(req.params.file)",
         "Resolve within a static root and reject `..`."),
    _doc("API-SEC-074", "MEDIUM", "Directory traversal pattern detected",
         "A literal `../` sequence appears, which may escape the intended directory.",
         'path = "../../etc/passwd"',
         "Normalize paths and reject traversal; this is a heuristic, so check the context."),
    # HTTP
    _doc("API-SEC-080", "LOW", "Insecure HTTP URL to external host",
         "An external URL uses plain HTTP, exposing traffic to interception.",
         'url = "http://api.example.com"',
         "Use HTTPS for external communication."),
    _doc("API-SEC-081", "INFO", "HTTP to localhost (dev only - review)",
         "A localhost HTTP URL may be a development leftover.",
         'url = "http://localhost:8080"',
         "Confirm it is not used for production traffic."),
    # XSS
    _doc("API-SEC-090", "MEDIUM", "Use of innerHTML with potential XSS",
         "Assigning to `innerHTML` can execute injected markup.",
         "el.innerHTML = userInput",
         "Use `textContent` or sanitize with a vetted library."),
    _doc("API-SEC-091", "MEDIUM", "React dangerouslySetInnerHTML usage",
         "React is told to inject raw HTML.",
         "<div dangerouslySetInnerHTML={{__html: html}} />",
         "Sanitize with DOMPurify or render structured content."),
    _doc("API-SEC-092", "MEDIUM", "document.write() XSS risk",
         "`document.write` injects markup into the document.",
         "document.write(userInput)",
         "Build DOM nodes with safe APIs."),
    _doc("API-SEC-093", "MEDIUM", "Unescaped user input in HTML response",
         "Request data is written directly into an HTML response.",
         "res.html(req.query.name)",
         "HTML-encode untrusted values."),
    # SSRF
    _doc("API-SEC-100", "HIGH", "Potential SSRF with user-controlled URL",
         "An outbound request target comes from request data.",
         "fetch(req.query.url)",
         "Allowlist outbound hosts and block link-local/metadata addresses."),
    _doc("API-SEC-101", "HIGH", "SSRF risk with urlopen",
         "`urlopen` receives request-derived input.",
         "urllib.request.urlopen(req.args['url'])",
         "Validate the scheme and host against an allowlist."),
    # Deserialization
    _doc("API-SEC-110", "CRITICAL", "Insecure deserialization with pickle",
         "`pickle.loads` can execute arbitrary code.",
         "pickle.loads(request.data)",
         "Use JSON or another data-only format."),
    _doc("API-SEC-111", "HIGH", "Unsafe YAML deserialization",
         "`yaml.load` without a safe loader can construct arbitrary objects.",
         "yaml.load(request.data)",
         "Use `yaml.safe_load`."),
    _doc("API-SEC-112", "HIGH", "PHP unserialize() deserialization risk",
         "`unserialize` on untrusted input enables object injection.",
         "unserialize($_POST['data'])",
         "Use JSON and validate the decoded structure."),
    # Weak ciphers/random
    _doc("API-SEC-120", "HIGH", "Weak/deprecated crypto API usage",
         "A deprecated cipher API is used without an IV/mode.",
         "crypto.createCipher('aes192', key)",
         "Use `createCipheriv` with AES-GCM and a random IV."),
    _doc("API-SEC-121", "HIGH", "Weak/obsolete cryptographic algorithm",
         "DES/3DES/RC4/Blowfish are no longer safe for new designs.",
         "Cipher.getInstance(\"DES\")",
         "Use AES-GCM or ChaCha20-Poly1305."),
    _doc("API-SEC-122", "MEDIUM", "Insecure random for security purposes",
         "`Math.random` is not cryptographically secure.",
         "token = Math.random().toString(36)",
         "Use `crypto.randomBytes`/`secrets` for security values."),
    # Mass assignment
    _doc("API-SEC-130", "MEDIUM", "Mass assignment risk with req.body",
         "All request fields are copied onto an object, including privileged ones.",
         "Object.assign(user, req.body)",
         "Whitelist assignable fields explicitly."),
    _doc("API-SEC-131", "MEDIUM", "Mass assignment in update operation",
         "An update accepts the request body wholesale.",
         "model.update(req.body)",
         "Use a DTO/allowlist for updatable fields."),
    # Misconfiguration
    _doc("API-SEC-140", "INFO", "Review helmet configuration",
         "`helmet()` is mounted; verify the headers match your deployment.",
         "helmet()",
         "Confirm CSP/HSTS settings; this is informational."),
    _doc("API-SEC-141", "LOW", "X-Powered-By header exposure",
         "The framework advertises itself in responses.",
         'X-Powered-By: Express',
         "Disable the header (`app.disable('x-powered-by')`)."),
    # CIS Kubernetes
    _doc("CIS-K8S-5.2.1", "HIGH", "Privileged container",
         "A privileged container has all host capabilities and can escape isolation.",
         "securityContext:\n  privileged: true",
         "Set `privileged: false`; add only the specific capabilities needed."),
    _doc("CIS-K8S-5.2.2", "HIGH", "Container runs as root (UID 0)",
         "Root inside the container increases the impact of an exploit.",
         "securityContext:\n  runAsUser: 0",
         "Set a non-zero `runAsUser` and `runAsNonRoot: true`."),
    _doc("CIS-K8S-5.2.4", "CRITICAL", "Pod uses host network namespace",
         "`hostNetwork` exposes node network interfaces and bypasses network policy.",
         "spec:\n  hostNetwork: true",
         "Remove `hostNetwork`; use a Service/Ingress instead."),
    _doc("CIS-K8S-5.2.5", "MEDIUM", "Privilege escalation allowed",
         "A process can gain more privileges than its parent.",
         "securityContext:\n  allowPrivilegeEscalation: true",
         "Set `allowPrivilegeEscalation: false`."),
    _doc("CIS-K8S-5.4.1", "MEDIUM", "No CPU limit on container",
         "A container without a CPU limit can starve its neighbours.",
         "resources: {}",
         "Add `resources.limits.cpu`."),
    _doc("CIS-K8S-5.4.2", "MEDIUM", "No memory limit on container",
         "A container without a memory limit can exhaust the node.",
         "resources: {}",
         "Add `resources.limits.memory`."),
)


def explain(rule_id: str) -> RuleDoc:
    """Look up a rule, falling back to a generic but actionable document."""
    key = rule_id.strip().upper()
    if key in _DOCS:
        return _DOCS[key]
    return RuleDoc(
        rule_id=rule_id,
        title=f"Rule {rule_id}",
        severity="UNKNOWN",
        why=(
            "This rule is emitted by an ACE policy or scanner that is not in the "
            "CLI's built-in catalog. The finding message describes the exact "
            "condition that matched."
        ),
        example="See the finding snippet reported by `ace scan`.",
        fix=(
            "Run `ace scan --expand "
            f"{rule_id}` to see every occurrence, then address the condition "
            "described in the finding message."
        ),
        suppress=(
            f"Add `{rule_id}` to `.ace.yml` (optionally scoped to a file):\n"
            f"    ace ignore {rule_id} --file path/to/file --reason \"why this is safe\""
        ),
    )


def known_rule_ids() -> list[str]:
    return sorted(_DOCS)
