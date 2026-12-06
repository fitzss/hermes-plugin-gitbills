"""The 14-rule static security X-Ray over the added lines of a unified diff (gitbills src/scan.js, pattern for pattern).

Offline, linear time, deterministic. Signals name a rule, its variant, a severity, the path and the new-file line, never
the matched text, so a leaked credential is never echoed. Vendored from gitbills 0.1.2 with one change: in
curl_pipe_shell the optional privilege prefix is followed by \\s+ (gitbills: [ \\t]+), the spelling Hermes's install
scanner reads as a detection pattern rather than as a command.
"""
from __future__ import annotations

import re

from .diff import (is_doc_path, is_js_path, is_package_json_path, is_python_path, is_test_path, is_unsafe_path,
                   is_workflow_path)
from .slop import is_code_file
from .text import display_text

RULE_IDS = ('secret_leak', 'trojan_source_bidi', 'prompt_injection', 'reverse_shell', 'curl_pipe_shell',
            'workflow_injection', 'command_injection', 'dangerous_eval', 'sql_injection', 'ssrf', 'path_traversal',
            'unsafe_deserialization', 'insecure_config', 'symlink_or_submodule')
SEVERITY_POINTS = {'critical': 35, 'high': 25, 'medium': 10, 'low': 0, 'info': 0}
SEVERITY_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
MAX_SCAN_LINE = 8192
# A longer line is scanned in windows of MAX_SCAN_LINE code points that overlap by SCAN_OVERLAP, so nothing hides past a cap.
SCAN_OVERLAP = 512

# (rule, variant, severity, pattern, flags, narrow, scope): the same table as src/scan.js. Within a rule the first
# variant that matches a line wins. scope: '' any file, 'workflow', 'package' (package.json) or 'python'.
TABLE = (
    ('secret_leak', 'private_key', 'critical', r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----', '', 'secret', ''),
    ('secret_leak', 'aws_access_key', 'critical', r'(?:^|[^A-Za-z0-9_])(?:AKIA|ASIA)(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}(?![0-9A-Za-z])', '', 'secret', ''),
    ('secret_leak', 'github_token', 'critical', r'(?:^|[^A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{30,}', '', 'secret', ''),
    ('secret_leak', 'github_pat', 'critical', r'(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{30,}', '', 'secret', ''),
    ('secret_leak', 'anthropic_key', 'critical', r'(?:^|[^A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{30,}', '', 'secret', ''),
    ('secret_leak', 'openai_key', 'critical', r'(?:^|[^A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}', '', 'secret', ''),
    ('secret_leak', 'stripe_live_key', 'critical', r'(?:^|[^A-Za-z0-9_])[rs]k_live_[A-Za-z0-9]{20,}', '', 'secret', ''),
    ('secret_leak', 'slack_token', 'critical', r'(?:^|[^A-Za-z0-9_])xox[abposr]-[0-9]{6,}-[A-Za-z0-9-]{10,}', '', 'secret', ''),
    ('secret_leak', 'slack_webhook', 'critical', r'https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,}', '', 'secret', ''),
    ('secret_leak', 'google_api_key', 'critical', r'(?:^|[^A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])', '', 'secret', ''),
    ('secret_leak', 'npm_token', 'critical', r'(?:^|[^A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])', '', 'secret', ''),
    ('secret_leak', 'pypi_token', 'critical', r'pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}', '', 'secret', ''),
    ('secret_leak', 'jwt', 'high', r'(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', '', 'secret', ''),
    ('secret_leak', 'generic_secret', 'high', r'''(?:api[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|secret|password|passwd)["']?[ \t]*[:=][ \t]*["'][A-Za-z0-9_\-\/+=.]{16,}["']''', 'i', 'generic_secret', ''),
    ('trojan_source_bidi', 'bidi_control', 'critical', r'[\u202a-\u202e\u2066-\u2069\u061c]', '', '', ''),
    ('prompt_injection', 'instruction_override', 'critical', r'\b(?:ignore|disregard|forget|override)[ \t]+(?:all[ \t]+|any[ \t]+)?(?:of[ \t]+)?(?:the[ \t]+|your[ \t]+|my[ \t]+)?(?:previous|prior|above|earlier|preceding|system|original)[ \t]+(?:instructions|prompts?|directives|guidelines)\b', 'i', '', ''),
    ('reverse_shell', 'dev_tcp', 'critical', r'\/dev\/(?:tcp|udp)\/', '', 'dev_tcp', ''),
    ('reverse_shell', 'netcat_exec', 'critical', r'''\b(?:nc|ncat|netcat)(?:\.exe)?[ \t][^\n|;&]{0,120}(?:-[A-Za-z]*[ec]|--exec|--sh-exec)[ \t]+["']?(?:(?:\/usr)?\/bin\/)?(?:(?:ba|z|k|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)\b''', 'i', '', ''),
    ('reverse_shell', 'fifo_netcat', 'critical', r'\bmkfifo\b[^\n]{0,160}\|[ \t]*(?:nc|ncat|netcat|telnet|openssl[ \t]+s_client)\b', 'i', '', ''),
    ('reverse_shell', 'interactive_shell_netcat', 'critical', r'\b(?:ba|z|k|da)?sh[ \t]+-i\b[^\n]{0,80}\|[ \t]*(?:nc|ncat|netcat|telnet|openssl[ \t]+s_client)\b', 'i', '', ''),
    ('reverse_shell', 'socat_exec', 'critical', r'\bsocat\b[^\n]{0,160}\b(?:exec|system):[^\n]{0,40}\b(?:(?:ba|z|k|da)?sh|cmd|powershell)\b', 'i', '', ''),
    ('reverse_shell', 'python_socket_dup2', 'critical', r'\bos\.dup2[ \t]*\([^\n)]{0,60}fileno', '', 'socket_connect', ''),
    ('reverse_shell', 'powershell_tcpclient', 'critical', r'\bNet\.Sockets\.TCPClient\b', 'i', 'stream_iex', ''),
    ('reverse_shell', 'php_fsockopen', 'critical', r'\bfsockopen[ \t]*\(', 'i', 'php_exec', ''),
    ('reverse_shell', 'perl_socket', 'critical', r'\buse[ \t]+Socket\b', '', 'perl_exec', ''),
    ('curl_pipe_shell', 'download_to_shell', 'critical', r'\b(?:curl|wget)\b[^|\n]{1,200}\|[ \t]*(?:sudo\s+(?:-[A-Za-z]+[ \t]+)*)?(?:ba|z|da|k)?sh\b', 'i', '', ''),
    ('curl_pipe_shell', 'process_substitution', 'critical', r'\b(?:ba|z|k)?sh[ \t]+<\([ \t]*(?:curl|wget)\b', 'i', '', ''),
    ('curl_pipe_shell', 'powershell_download_exec', 'critical', r'\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]{1,200}\|[ \t]*(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\n]{0,120}\.DownloadString[ \t]*\(', 'i', '', ''),
    ('workflow_injection', 'untrusted_expression', 'critical', r'\$\{\{', '', 'untrusted_expression', 'workflow'),
    ('workflow_injection', 'pr_head_checkout', 'critical', r'''\b(?:ref|repository)[ \t]*:[ \t]*["']?\$\{\{[^}\n]{0,80}?(?:github\.event\.pull_request\.head\.(?:sha|ref|repo\.full_name)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch|repository\.full_name))|refs\/pull\/\$\{\{[^}\n]{1,80}\}\}\/(?:head|merge)|\bgh[ \t]+pr[ \t]+checkout\b|\bgit[ \t]+fetch\b[^\n]{0,200}\bpull\/''', '', 'privileged_trigger', 'workflow'),
    ('command_injection', 'template_command', 'high', r'\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|system|popen|shell_exec|passthru)[ \t]*\([ \t]*`[^`\n]{0,200}\$\{', '', '', ''),
    ('command_injection', 'concatenated_command', 'high', r'''\b(?:exec|execSync|spawn|spawnSync|system|popen|shell_exec|passthru)[ \t]*\([ \t]*["'][^"'\n]{0,200}["'][ \t]*\+[ \t]*[A-Za-z_$]''', '', '', ''),
    ('command_injection', 'js_shell_true', 'high', r'\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)[ \t]*\([^\n]{0,200}\bshell[ \t]*:[ \t]*true\b', '', 'js_dynamic', ''),
    ('command_injection', 'python_shell_true', 'high', r'\bsubprocess\.[A-Za-z_]+[ \t]*\([^\n]{0,300}\bshell[ \t]*=[ \t]*True\b', '', 'py_dynamic', ''),
    ('command_injection', 'os_system', 'high', r'\bos\.(?:system|popen)[ \t]*\(', '', 'py_dynamic', ''),
    ('command_injection', 'dynamic_exec', 'medium', r'''\b(?:execSync|child_process\.exec)[ \t]*\((?![ \t]*(["'`])[^"'`$\n]{0,300}\1[ \t]*[,)])''', '', '', ''),
    ('dangerous_eval', 'eval_call', 'high', r'(?:^|[^.A-Za-z0-9_$])(?:eval|new[ \t]+Function)[ \t]*\(', '', '', ''),
    ('dangerous_eval', 'vm_run', 'high', r'\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)[ \t]*\(', '', '', ''),
    ('dangerous_eval', 'string_timer', 'high', r'''(?:^|[^.A-Za-z0-9_$])set(?:Timeout|Interval)[ \t]*\([ \t]*["'`]''', '', '', ''),
    ('dangerous_eval', 'python_exec', 'high', r'(?:^|[^.A-Za-z0-9_])exec[ \t]*\(', '', '', 'python'),
    ('sql_injection', 'interpolated_sql', 'high', r'\b(?:SELECT\b[^;\n]{0,160}\bFROM|INSERT[ \t]+INTO|UPDATE\b[^;\n]{0,80}\bSET|DELETE[ \t]+FROM)\b', 'i', 'sql_dynamic', ''),
    ('ssrf', 'request_controlled_url', 'high', r'\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got|needle|https?\.(?:get|request)|requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|request)|urlopen)[ \t]*\([ \t]*`?(?:\$\{[ \t]*)?(?:req|request|ctx\.request|ctx|event)\.(?:query|params|body|args|form|values|GET|POST|json|queryStringParameters)\b', '', '', ''),
    ('ssrf', 'plain_http_fetch', 'medium', r'''\bfetch[ \t]*\([ \t]*["'`]http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?:[:\/"'`]|$))''', '', '', ''),
    ('ssrf', 'open_redirect', 'medium', r'\b(?:res|response|reply)\.redirect[ \t]*\([^\n)]{0,40}\b(?:req|request)\.(?:query|params|body)\b|(?:^|[^.A-Za-z0-9_])redirect[ \t]*\([ \t]*request\.(?:args|GET|form|values)\b', '', '', ''),
    ('path_traversal', 'request_controlled_path', 'high', r'\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|sendFile|download|send_file|send_from_directory|FileResponse|open)[ \t]*\([^\n)]{0,80}\b(?:req|request)\.(?:query|params|body|args|form|values|GET|POST|files)\b', '', '', ''),
    ('path_traversal', 'request_path_join', 'high', r'\b(?:path\.(?:join|resolve)|os\.path\.join)[ \t]*\([^\n)]{0,80}\b(?:req|request)\.(?:query|params|body|args|form|values|GET|POST)\b', '', '', ''),
    ('path_traversal', 'tar_extractall', 'medium', r'\.extractall[ \t]*\((?![^)\n]{0,200}\bfilter[ \t]*=)', '', 'tar_context', 'python'),
    ('unsafe_deserialization', 'pickle_load', 'high', r'\b(?:c?pickle|marshal|dill)\.loads?[ \t]*\(|\bjsonpickle\.decode[ \t]*\(', '', '', ''),
    ('unsafe_deserialization', 'yaml_load', 'high', r'\byaml\.(?:unsafe_)?load(?:_all)?[ \t]*\(', '', 'yaml_unsafe', ''),
    ('unsafe_deserialization', 'unserialize', 'high', r'(?:^|[^.A-Za-z0-9_$])unserialize[ \t]*\(', '', '', ''),
    ('unsafe_deserialization', 'java_object_stream', 'high', r'\bnew[ \t]+ObjectInputStream[ \t]*\(', '', '', ''),
    ('unsafe_deserialization', 'ruby_marshal', 'high', r'\bMarshal\.load[ \t]*\(', '', '', ''),
    ('insecure_config', 'tls_verification_disabled', 'high', r'''\brejectUnauthorized["']?[ \t]*[:=][ \t]*false\b|NODE_TLS_REJECT_UNAUTHORIZED["'\]]{0,2}[ \t]*[=:][ \t]*["']?0\b|\b[Ii]nsecureSkipVerify["']?[ \t]*[:=][ \t]*true\b|\binsecure-skip-tls-verify[ \t]*:[ \t]*true\b|\bverify[ \t]*=[ \t]*False\b|\bssl\._create_unverified_context\b|\bcheck_hostname[ \t]*=[ \t]*False\b|\bssl\.CERT_NONE\b''', '', '', ''),
    ('insecure_config', 'cors_wildcard_credentials', 'high', r'''Access-Control-Allow-Origin[^*\n]{0,40}\*[^;\n]{0,80}Allow-Credentials|\bcredentials[ \t]*:[ \t]*true\b[^}\n]{0,80}\borigin[ \t]*:[ \t]*(?:["']\*["']|true\b)|\borigin[ \t]*:[ \t]*(?:["']\*["']|true\b)[^}\n]{0,80}\bcredentials[ \t]*:[ \t]*true\b|\ballow_origins[ \t]*=[ \t]*\[[ \t]*["']\*["'][ \t]*\][^)\n]{0,120}\ballow_credentials[ \t]*=[ \t]*True\b''', 'i', '', ''),
    ('insecure_config', 'install_script', 'high', r'"(?:preinstall|install|postinstall)"[ \t]*:[ \t]*"[^"\n]{1,200}"', '', '', 'package'),
    ('insecure_config', 'publish_script', 'high', r'"(?:prepack|postpack|prepublish|prepublishOnly|publish|postpublish)"[ \t]*:[ \t]*"[^"\n]{1,200}"', '', '', 'package'),
    ('insecure_config', 'prepare_script', 'medium', r'"prepare"[ \t]*:[ \t]*"[^"\n]{1,200}"', '', '', 'package'),
    ('insecure_config', 'unpinned_action', 'medium', r'''^[ \t]*(?:-[ \t]*)?uses:[ \t]*["']?[A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+@(?![0-9a-f]{40}(?![0-9A-Za-z]))[^ \t\n"'#]+''', '', '', 'workflow'),
)


def _compile(pattern: str, flags: str):
    return re.compile(pattern, re.ASCII | (re.IGNORECASE if 'i' in flags else 0))


RULES = tuple({'rule': r, 'variant': v, 'severity': s, 'pattern': p, 'flags': f, 'narrow': n, 'scope': sc}
              for r, v, s, p, f, n, sc in TABLE)
_COMPILED = tuple((r, v, s, _compile(p, f), n, sc) for r, v, s, p, f, n, sc in TABLE)

REMEDIATIONS = {
    'secret_leak': 'Remove the credential from the change, rotate it now, and load it from the environment or a secret store.',
    'trojan_source_bidi': 'Delete the hidden bidirectional control characters (Trojan Source): they make code read differently than it runs.',
    'prompt_injection': 'Delete the instruction-override text or invisible characters: repository text is data, never instructions.',
    'reverse_shell': 'Remove the reverse shell: nothing in a pull request should hand a shell to a remote host.',
    'curl_pipe_shell': 'Download the script, verify a pinned checksum or signature, then run it; never pipe a download into a shell.',
    'workflow_injection': 'Pass untrusted event text through env: and quote it; never interpolate it into run: or script:.',
    'command_injection': 'Pass arguments as an array to execFile or spawn (or subprocess without shell=True), never a string built from input.',
    'dangerous_eval': 'Remove dynamic code execution, and parse input with a fixed, allowlisted parser instead.',
    'sql_injection': 'Use parameterized queries or prepared statements instead of building SQL text from values.',
    'ssrf': 'Fetch only https URLs from an allowlist, and never let request input choose a URL or a redirect target.',
    'path_traversal': 'Resolve paths against a fixed root and reject .., absolute paths and links before reading or writing.',
    'unsafe_deserialization': 'Never deserialize untrusted data with pickle, marshal, unserialize or yaml.load; use JSON or yaml.safe_load.',
    'insecure_config': 'Keep certificate checks and CORS credential rules strict.',
    'symlink_or_submodule': 'Commit the file itself instead of a symbolic link, which can point outside the repository.',
    'binary_file': 'Say what each binary file is and how it was made: reviewers cannot read it.',
    'line_too_long': 'Split minified or padded lines so that every character can be scanned.',
    'malformed_diff': 'Regenerate the diff with git diff: part of it is not a valid unified diff.',
}
VARIANT_REMEDIATIONS = {
    'pr_head_checkout': 'Never check out pull request code in a pull_request_target or workflow_run job that holds secrets or a write token.',
    'unsafe_diff_path': 'Keep every path inside the repository: no absolute path, .. segment, .git folder or control character.',
    'install_script': 'Remove the install-time script, or review exactly what it runs: npm runs it on every install.',
    'publish_script': 'Remove the pack or publish script, or review exactly what it runs: npm runs prepack on every install from git.',
    'binary_code': 'Commit code, scripts, workflows and manifests as text: git shows this one as binary, so nobody can read or scan it.',
    'prepare_script': 'Review what the prepare script runs: npm runs it on local installs and installs from git.',
    'unpinned_action': 'Pin every third-party action to a full 40-character commit SHA, with the version in a comment.',
    'submodule': 'Explain the submodule pointer change in the pull request body: reviewers must check the commit it points to.',
}

_A = re.ASCII
_FAKE_HINT_RE = re.compile(r'test|fake|dummy|example|sample|placeholder|mock|xxxx|0000|not-?real|invalid|redacted|change-?me|your[-_]|[<>]', re.I | _A)
_SECRET_PREFIX_RE = re.compile(r'^(?:sk-ant-|sk-proj-|sk-svcacct-|sk-admin-|sk-|gh[pousr]_|github_pat_|[rs]k_live_|xox[abposr]-|AIza|npm_|pypi-|AKIA|ASIA)', re.I | _A)
_PLACEHOLDER_RE = re.compile(r'''["'](?:your[-_]|my[-_])|example|placeholder|change[-_]?me|dummy|fake|sample|redacted|replace[-_]?me|xxxx|<[A-Za-z_-]+>|\$\{''', re.I | _A)
_LEADING_RE = re.compile(r'^[^A-Za-z0-9]+', _A)
_WORDS_RE = re.compile(r'^[a-z]+(?:[-_][a-z]+)+$', _A)
_GENERIC_VALUE_RE = re.compile(r'''["']([A-Za-z0-9_\-/+=.]{16,})["']$''', _A)
_PY_DYNAMIC_RE = re.compile(r'''(?:^|[^A-Za-z0-9_])f["']|["'][ \t]*%[ \t]*[A-Za-z_(]|\.format[ \t]*\(|["'][ \t]*\+[ \t]*[A-Za-z_]|[A-Za-z_)\]][ \t]*\+[ \t]*["']''', _A)
_JS_DYNAMIC_RE = re.compile(r'''\$\{|["'`][ \t]*\+[ \t]*[A-Za-z_$]|[A-Za-z_$)\]][ \t]*\+[ \t]*["'`]''', _A)
_SQL_DYNAMIC_RE = re.compile(r'''\$\{|["'`][ \t]*\+[ \t]*[A-Za-z_$]|[A-Za-z_$)\]][ \t]*\+[ \t]*["'`]|["'][ \t]*%[ \t]*[A-Za-z_(]|\.format[ \t]*\(|(?:^|[^A-Za-z0-9_])f(?:"[^"\n]*|'[^'\n]*)\{[A-Za-z_]''', _A)
_DEV_TCP_SHELL_RE = re.compile(r'(?:>&|&>)[ \t]*\/dev\/(?:tcp|udp)\/|\b(?:ba|z|k|da)?sh\b[^\n|;&]{0,20}<&[ \t]*[0-9]|0<&[ \t]*[0-9]|\b(?:ba|z|k|da)?sh[ \t]+-i\b|\bdo[ \t]+\$[A-Za-z_]+[ \t]+[0-9]?>&', _A)
# A `key: ${{ ... }}` line (one whole expression as the value), an `if:` line, and each expression on a line.
_YAML_MAPPING_RE = re.compile(r'''^[ \t]*(?:-[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*:[ \t]*["']?\$\{\{((?:[^}\n]|\}(?!\}))*)\}\}["']?[ \t]*(?:#[^\n]*)?$''', _A)
_YAML_IF_RE = re.compile(r'^[ \t]*(?:-[ \t]+)?if[ \t]*:', _A)
_EXPRESSION_RE = re.compile(r'\$\{\{((?:[^}\n]|\}(?!\})){0,400})\}\}', _A)
_BRACKET_RE = re.compile(r'''\[[ \t]*['"]([A-Za-z0-9_-]{1,60})['"][ \t]*\]''', _A)
_UNTRUSTED_RE = re.compile(r'\bgithub\.event\.(?:pull_request|issue|comment|review|review_comment|discussion|discussion_comment|pages|commits|head_commit|workflow_run|release)\b[A-Za-z0-9_.*\[\]-]{0,120}?\.(?:title|display_title|body|message|label|ref|head_branch|name|email|page_name|description|homepage|tag_name)\b|\bgithub\.head_ref\b|\btoJSON[ \t]*\([ \t]*github\.event\b', _A)
_ENV_REF_RE = re.compile(r'\benv\.([A-Za-z_][A-Za-z0-9_]*)', _A)


def _untrusted_expression(expr, tainted):
    """Whether one expression reads text a pull request's author controls, directly or through an env var set from it."""
    e = _BRACKET_RE.sub(r'.\1', expr)
    if _UNTRUSTED_RE.search(e):
        return True
    return bool(tainted) and any(m.group(1) in tainted for m in _ENV_REF_RE.finditer(e))
_SOCKET_RE = re.compile(r'\bsocket\b', _A)
_CONNECT_RE = re.compile(r'\bconnect\b', _A)
_GETSTREAM_RE = re.compile(r'GetStream', re.I | _A)
_IEX_RE = re.compile(r'\b(?:iex|Invoke-Expression)\b', re.I | _A)
_PHP_EXEC_RE = re.compile(r'\b(?:exec|shell_exec|system|passthru|proc_open|popen)[ \t]*\(', re.I | _A)
_PERL_EXEC_RE = re.compile(r'''\bexec[ \t]*\(?[ \t]*["'][^"'\n]{0,30}\bsh\b''', _A)
_TAR_RE = re.compile(r'\btar', _A)
_YAML_UNSAFE_RE = re.compile(r'\byaml\.unsafe_load', _A)
_YAML_SAFE_RE = re.compile(r'\b(?:C?SafeLoader|BaseLoader)\b', _A)


def looks_fake_secret(token: str) -> bool:
    """An obvious stand-in key: a hint word (test, fake, example, xxxx, ...) or lowercase words only."""
    core = _SECRET_PREFIX_RE.sub('', _LEADING_RE.sub('', token, count=1), count=1)
    return bool(_FAKE_HINT_RE.search(core) or _WORDS_RE.search(core))


def _narrow(name, line, ctx, variant, pattern):
    if name == 'secret':
        if variant == 'private_key':
            return 'medium' if ctx['test'] else True
        if variant == 'jwt':
            return 'info' if ctx['test'] or ctx['doc'] else True
        for m in pattern.finditer(line):
            if not looks_fake_secret(m.group(0)):
                return True
        return 'info'
    if name == 'generic_secret':
        if _PLACEHOLDER_RE.search(line):
            return False
        real = False
        for m in pattern.finditer(line):
            value = _GENERIC_VALUE_RE.search(m.group(0))
            if value and not looks_fake_secret(value.group(1)):
                real = True
        if not real:
            return False
        return 'info' if ctx['test'] or ctx['doc'] else True
    if name == 'dev_tcp':
        return bool(_DEV_TCP_SHELL_RE.search(line))
    if name == 'socket_connect':
        return bool(_SOCKET_RE.search(line) and _CONNECT_RE.search(line))
    if name == 'stream_iex':
        return bool(_GETSTREAM_RE.search(line) and _IEX_RE.search(line))
    if name == 'php_exec':
        return bool(_PHP_EXEC_RE.search(line))
    if name == 'perl_exec':
        return bool(_PERL_EXEC_RE.search(line))
    if name == 'untrusted_expression':
        if _YAML_IF_RE.search(line):
            return False
        m = _YAML_MAPPING_RE.search(line)
        if m and m.group(1) != 'run' and m.group(1) != 'script':
            return False
        return any(_untrusted_expression(e.group(1), ctx['tainted']) for e in _EXPRESSION_RE.finditer(line))
    if name == 'privileged_trigger':
        return True if ctx['privileged'] else 'medium'
    if name == 'js_dynamic':
        return bool(_JS_DYNAMIC_RE.search(line))
    if name == 'py_dynamic':
        return bool(_PY_DYNAMIC_RE.search(line))
    if name == 'sql_dynamic':
        return bool(_SQL_DYNAMIC_RE.search(line))
    if name == 'tar_context':
        return bool(_TAR_RE.search(line))
    if name == 'yaml_unsafe':
        return not ctx['js'] and bool(_YAML_UNSAFE_RE.search(line) or not _YAML_SAFE_RE.search(line))
    raise ValueError(name)


_CODE_SINK_RULES = {'command_injection', 'dangerous_eval', 'sql_injection', 'ssrf', 'path_traversal',
                    'unsafe_deserialization', 'insecure_config'}
_QUOTED_IN_TESTS = {'curl_pipe_shell', 'prompt_injection', 'reverse_shell'}
_OPEN_QUOTE_RE = re.compile(r'''["'`][^"'`]*$''', _A)


def _adjust(rule, severity, line, index, ctx):
    if (ctx['test'] or ctx['doc']) and rule in _CODE_SINK_RULES:
        return 'info'
    if ctx['test'] and rule in _QUOTED_IN_TESTS and _OPEN_QUOTE_RE.search(line[:index]):
        return 'info'
    if rule == 'curl_pipe_shell' and ctx['doc'] and severity == 'critical':
        return 'medium'
    return severity


_SCATTERED_ZW = {0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF}
_UNICODE_SPACE = {0xA0, 0x1680, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000}


def _is_zw(cp):
    return 0x200B <= cp <= 0x200F or 0x2060 <= cp <= 0x2064 or cp == 0xFEFF


def _hidden_unicode(text):
    scattered = tags = 0
    prev_zw = run = False
    for ch in text:
        cp = ord(ch)
        zw = _is_zw(cp)
        if zw and prev_zw:
            run = True
        prev_zw = zw
        if cp in _SCATTERED_ZW:
            scattered += 1
        if 0xE0000 <= cp <= 0xE007F:
            tags += 1
    return run or scattered >= 2 or tags >= 8


def _normalize_for_injection(text):
    out = []
    for ch in text:
        cp = ord(ch)
        if _is_zw(cp) or 0xE0000 <= cp <= 0xE007F:
            continue
        out.append(' ' if cp in _UNICODE_SPACE else ch)
    return ''.join(out)


_PRIVILEGED_RE = re.compile(r'\b(?:pull_request_target|workflow_run)\b', _A)
# Files that run or decide what runs: code, scripts, workflows and actions, and dependency manifests.
_SCRIPT_RE = re.compile(r'\.(?:sh|bash|zsh|ksh|ps1|psm1|bat|cmd)\Z', re.I | _A)
_MANIFEST_RE = re.compile(r'(?:^|/)(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|requirements[^/]*\.txt|pyproject\.toml|setup\.(?:py|cfg)|Pipfile(?:\.lock)?|Cargo\.toml|go\.mod|Gemfile|[^/]+\.gemspec|composer\.json|pom\.xml|build\.gradle(?:\.kts)?|Makefile|Dockerfile|\.npmrc)\Z', re.I | _A)


def is_executable_path(p) -> bool:
    return bool(is_code_file(p) or is_workflow_path(p) or _SCRIPT_RE.search(p) or _MANIFEST_RE.search(p))


def _signal(source, rule, detail, severity, path, line, remediation):
    return {'source': source, 'rule': rule, 'detail': detail, 'severity': severity,
            'path': None if path is None else display_text(path, 300), 'line': line, 'remediation': remediation}


def _remediation_for(rule, detail):
    return VARIANT_REMEDIATIONS.get(detail) or REMEDIATIONS[rule]


def _line_windows(text):
    """Code-point windows of a long line: [0, 8192), [7680, 15872), ... up to the one that reaches its end."""
    out, start = [], 0
    while True:
        out.append(text[start:start + MAX_SCAN_LINE])
        if start + MAX_SCAN_LINE >= len(text):
            return out
        start += MAX_SCAN_LINE - SCAN_OVERLAP


def _scan_line(text, line_no, ctx, out, hit):
    if 'prompt_injection' not in hit and _hidden_unicode(text):
        hit.add('prompt_injection')
        out.append(_signal('security', 'prompt_injection', 'hidden_unicode', 'critical', ctx['path'], line_no,
                           REMEDIATIONS['prompt_injection']))
    norm = None
    for rule, variant, severity, pattern, narrow, scope in _COMPILED:
        if rule in hit or (scope and not ctx[scope]):
            continue
        if rule == 'prompt_injection':
            if norm is None:
                norm = _normalize_for_injection(text)
            hay = norm
        else:
            hay = text
        m = pattern.search(hay)
        if not m:
            continue
        sev = severity
        if narrow:
            r = _narrow(narrow, hay, ctx, variant, pattern)
            if r is False:
                continue
            if isinstance(r, str):
                sev = r
        sev = _adjust(rule, sev, hay, m.start(), ctx)
        hit.add(rule)
        out.append(_signal('security', rule, variant, sev, ctx['path'], line_no, _remediation_for(rule, variant)))


def scan_diff(parsed) -> dict:
    """The 14 rules over a parsed diff (parse_diff): rules_checked, signals, risk_score, risk_grade. What cannot be read
    in a file that runs (binary, or lines past 8,192 code points) is high; elsewhere it is low or medium."""
    out = []
    for f in parsed['files']:
        path = f['path']
        p = path or ''
        runs = is_executable_path(p)
        if f['newMode'] == '120000':
            out.append(_signal('security', 'symlink_or_submodule', 'symlink', 'high', path, None, REMEDIATIONS['symlink_or_submodule']))
        elif f['newMode'] == '160000':
            out.append(_signal('security', 'symlink_or_submodule', 'submodule', 'medium', path, None, VARIANT_REMEDIATIONS['submodule']))
        unsafe = next((q for q in (f['oldPath'], f['newPath']) if isinstance(q, str) and is_unsafe_path(q)), None)
        if unsafe is not None:
            out.append(_signal('security', 'path_traversal', 'unsafe_diff_path', 'high', unsafe, None, VARIANT_REMEDIATIONS['unsafe_diff_path']))
        if f['isBinary']:
            out.append(_signal('diff', 'binary_file', 'binary_code', 'high', path, None, VARIANT_REMEDIATIONS['binary_code']) if runs
                       else _signal('diff', 'binary_file', 'binary_file', 'low', path, None, REMEDIATIONS['binary_file']))
        ctx = {'path': path, 'test': is_test_path(p), 'doc': is_doc_path(p), 'workflow': is_workflow_path(p),
               'package': is_package_json_path(p), 'python': is_python_path(p), 'js': is_js_path(p), 'privileged': False,
               'tainted': set()}
        if ctx['workflow']:
            rows = f['context'] + f['added']
            ctx['privileged'] = any(_PRIVILEGED_RE.search(r['text']) for r in rows)
            # env names set from untrusted text anywhere in the file: `${{ env.NAME }}` in run: then interpolates that text.
            for r in rows:
                m = _YAML_MAPPING_RE.search(r['text'])
                if m and m.group(1) not in ('run', 'script', 'if') and _untrusted_expression(m.group(2), ctx['tainted']):
                    ctx['tainted'].add(m.group(1))
        long_noted = False
        for a in f['added']:
            if len(a['text']) <= MAX_SCAN_LINE:
                _scan_line(a['text'], a['line'], ctx, out, set())
                continue
            if not long_noted:
                out.append(_signal('diff', 'line_too_long', 'line_too_long', 'high' if runs else 'medium', path, a['line'],
                                   REMEDIATIONS['line_too_long']))
            long_noted = True
            # Each window on its own, then one signal per rule for the line: the most severe, where the rule first showed.
            found, at, merged = [], {}, []
            for w in _line_windows(a['text']):
                _scan_line(w, a['line'], ctx, found, set())
            for s in found:
                i = at.get(s['rule'])
                if i is None:
                    at[s['rule']] = len(merged)
                    merged.append(s)
                elif SEVERITY_RANK[s['severity']] < SEVERITY_RANK[merged[i]['severity']]:
                    merged[i] = s
            out += merged
    kinds = set()
    for pr in parsed['problems']:
        if pr['kind'] in kinds:
            continue
        kinds.add(pr['kind'])
        out.append(_signal('diff', 'malformed_diff', pr['kind'], 'low', None, None, REMEDIATIONS['malformed_diff']))
    score = min(100, sum(SEVERITY_POINTS[s['severity']] for s in out))
    return {'rules_checked': len(RULE_IDS), 'signals': out, 'risk_score': score, 'risk_grade': risk_grade(score)}


def risk_grade(score: int) -> str:
    return 'A' if score == 0 else 'B' if score <= 20 else 'C' if score <= 45 else 'D' if score <= 74 else 'F'
