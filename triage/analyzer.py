"""Offline, explainable email triage. Never retrieves indicators or runs attachments."""
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from hashlib import sha256
from html.parser import HTMLParser
from urllib.parse import urlsplit
from datetime import datetime, timezone
import ipaddress
import re

MAX_BYTES = 2 * 1024 * 1024
URL_RE = re.compile(r'https?://[^\s<>"\x27]+', re.I)
RISKY_EXTENSIONS = {'.exe', '.com', '.scr', '.pif', '.msi', '.jar', '.js', '.jse', '.vbs', '.vbe', '.wsf', '.hta', '.bat', '.cmd', '.ps1', '.lnk', '.chm', '.iso', '.img', '.docm', '.xlsm', '.pptm', '.html', '.htm', '.svg'}
# Link text such as "www.bank.example" or "bank.com". File names such as "report.pdf" do not match.
BARE_HOST_RE = re.compile(r'(?:www\.[\w.-]+|(?:[\w-]+\.)+(?:com|net|org|edu|gov|io|co|info|biz|au|uk|nz|ca|us|eu))(?:/\S*)?', re.I)
# Boundaries that separate words when HTML is flattened. Inline tags such as <b> do not.
SEPARATORS = {'a', 'address', 'article', 'blockquote', 'br', 'center', 'div', 'dd', 'dl', 'dt', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hr', 'li', 'main', 'ol', 'option', 'p', 'pre', 'section', 'table', 'td', 'th', 'title', 'tr', 'ul'}


def defang(value):
    return re.sub(r'http(?=s?://)', 'hxxp', str(value), flags=re.I).replace('.', '[.]').replace('@', '[@]')


def hostname(value):
    try:
        host = (urlsplit(value).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''
    if host.isascii():
        return host
    # Show internationalized names in the ASCII form used by DNS, so lookalikes are visible.
    try:
        return host.encode('idna').decode('ascii')
    except UnicodeError:
        return '.'.join(label if label.isascii() else 'xn--' + label.encode('punycode').decode('ascii') for label in host.split('.'))


def same_site(first, second):
    """Whether the hosts are equal, or one is a subdomain of the other."""
    first, second = first.removeprefix('www.'), second.removeprefix('www.')
    return first == second or first.endswith('.' + second) or second.endswith('.' + first)


def trim_url(value):
    """Remove sentence punctuation and unmatched closing brackets from a URL found in text."""
    extra = {')': value.count(')') - value.count('('), ']': value.count(']') - value.count('[')}
    end = len(value)
    while end and (value[end - 1] in '.,;:!?' or extra.get(value[end - 1], 0) > 0):
        if value[end - 1] in extra:
            extra[value[end - 1]] -= 1
        end -= 1
    return value[:end]


def domain(address):
    return parseaddr(str(address))[1].rsplit('@', 1)[-1].lower() if '@' in str(address) else ''


class HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links, self.active, self.hidden = [], [], None, 0

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style'):
            self.hidden += 1
        if tag in SEPARATORS:
            self.text.append(' ')
        if tag == 'a':
            self.finish_link()  # Browsers end an open link when another one starts.
            # A bare href attribute has the value None. Browsers ignore this whitespace.
            self.active = [re.sub(r'[\t\r\n]', '', dict(attrs).get('href') or '').strip(), '']

    def handle_endtag(self, tag):
        if tag in ('script', 'style'):
            self.hidden = max(0, self.hidden - 1)
        if tag in SEPARATORS:
            self.text.append(' ')
        if tag == 'a':
            self.finish_link()

    def finish_link(self):
        if self.active:
            self.links.append(self.active)
            self.active = None

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)
            if self.active:
                self.active[1] += data


def analyze(raw):
    if not isinstance(raw, bytes) or not raw.strip():
        raise ValueError('Provide a non-empty RFC 5322 email or .eml file.')
    if len(raw) > MAX_BYTES:
        raise ValueError('Email exceeds the 2 MiB limit.')
    # A byte-order mark or leading blank lines would otherwise hide every header.
    # The evidence hash below still covers the original bytes.
    source = re.sub(rb'\A(?:[ \t]*\r?\n)+', b'', raw.removeprefix(b'\xef\xbb\xbf'))
    message = BytesParser(policy=policy.default).parsebytes(source)
    if not any(message.get(key) for key in ('From', 'To', 'Subject', 'Date')):
        raise ValueError('No recognizable email headers found. Include From, To, or Subject.')
    findings, bodies, links, attachments, defects = [], [], [], [], []

    def add(rule, points, title, evidence):
        if not any(f['rule'] == rule for f in findings):
            findings.append(dict(rule=rule, points=points, title=title, evidence=evidence))

    def parts(node):
        yield node
        # Attached emails are evidence containers, not the outer message body.
        if node.is_multipart() and not node.get_filename() and node.get_content_disposition() != 'attachment':
            for child in node.iter_parts():
                yield from parts(child)

    for part in parts(message):
        defects.extend(type(d).__name__ for d in part.defects)
        name = part.get_filename()
        if name or part.get_content_disposition() == 'attachment':
            payload = part.get_payload(decode=True) or b''
            attachments.append({'name': name or '(unnamed)', 'type': part.get_content_type(), 'bytes': len(payload), 'sha256': sha256(payload).hexdigest() if not part.is_multipart() else None})
            if name and any(name.lower().rstrip('. ').endswith(ext) for ext in RISKY_EXTENSIONS):
                add('ATTACHMENT_RISK', 25, 'Potentially executable or active attachment', name)
            if name and re.search(r'\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png)\.[^.]+$', name, re.I):
                add('DOUBLE_EXTENSION', 15, 'Attachment uses a double extension', name)
            continue
        if part.is_multipart():
            continue
        if part.get_content_type() in ('text/plain', 'text/html'):
            payload = part.get_payload(decode=True) or b''
            try:
                body = payload.decode(part.get_content_charset() or 'utf-8', errors='replace')
            except (LookupError, ValueError):  # Unknown or unusable charset label.
                body = payload.decode('utf-8', errors='replace')
            if part.get_content_type() == 'text/html':
                parser = HTMLText()
                try:
                    parser.feed(body)
                    parser.close()  # Flush text that is buffered at the end of the document.
                except AssertionError:  # Some Python versions reject malformed declarations.
                    defects.append('MalformedHTMLDefect')
                parser.finish_link()
                bodies.append(''.join(parser.text))
                links.extend(parser.links)
            else:
                bodies.append(body)
    body = '\n\n'.join(bodies)
    urls = sorted(set([trim_url(u) for u in URL_RE.findall(body)] + [href for href, _ in links if href.lower().startswith(('http://', 'https://'))]))
    for href, label in links:
        if URL_RE.match(label.strip()) and hostname(href) and hostname(label.strip()) != hostname(href):
            add('LINK_MISMATCH', 25, 'Visible link and destination hosts differ', f'{defang(label.strip())} → {defang(href)}')
        elif BARE_HOST_RE.fullmatch(label.strip()) and hostname(href) and not same_site(hostname('https://' + label.strip()), hostname(href)):
            add('LINK_MISMATCH', 25, 'Visible link and destination hosts differ', f'{defang(label.strip())} → {defang(href)}')
    for url in urls:
        host = hostname(url)
        try:
            ipaddress.ip_address(host)
            add('IP_URL', 15, 'Link points directly to an IP address', defang(url))
        except ValueError:
            pass
        if 'xn--' in host:
            add('PUNYCODE', 10, 'Internationalized hostname needs review', defang(host))
        try:
            if urlsplit(url).username:
                add('URL_USERINFO', 15, 'URL contains a misleading user-information section', defang(url))
        except ValueError:
            add('MALFORMED_URL', 5, 'Malformed URL', defang(url))
    sender = str(message.get('From', ''))
    reply = str(message.get('Reply-To', ''))
    reply_domains = sorted({domain(address) for _, address in getaddresses([reply])} - {''})
    different = [value for value in reply_domains if value != domain(sender)]
    if domain(sender) and different:
        add('REPLY_TO', 15, 'Reply-To domain differs from sender', f'{defang(domain(sender))} → {defang(", ".join(different))}')
    auth_headers = [str(x) for x in message.get_all('Authentication-Results', [])]
    auth = {key: sorted(set(re.findall(r'(?<![\w.-])' + key + r'\s*=\s*([a-z]+)', '\n'.join(auth_headers), re.I))) for key in ('spf', 'dkim', 'dmarc')}
    auth = {key: [value.lower() for value in values] for key, values in auth.items()}
    for key, points in [('spf', 10), ('dkim', 10), ('dmarc', 20)]:
        if any(value in ('fail', 'softfail', 'permerror') for value in auth[key]):
            add('AUTH_' + key.upper(), points, f'Reported {key.upper()} failure', 'Unverified header claim: ' + ', '.join(auth[key]))
    subject = str(message.get('Subject', '(no subject)'))
    combined = subject + '\n' + body
    if re.search(r'urgent|immediately|suspend(?:ed)?|within \d+ hours|final warning', combined, re.I):
        add('URGENCY', 10, 'Urgency or account-pressure language', 'Message contains urgency/account-pressure terms; context is required.')
    if re.search(r'verify (?:your )?(?:account|password)|confirm (?:your )?password|sign in|log in|login', combined, re.I) and urls:
        add('CREDENTIALS', 15, 'Sign-in request with an external link', 'Credential-related wording appears alongside at least one URL.')
    if defects:
        add('PARSER_DEFECT', 0, 'Email parsing anomalies', ', '.join(sorted(set(defects))))
    score = min(100, sum(f['points'] for f in findings))
    level = 'High' if score >= 50 else 'Medium' if score >= 20 else 'Low'
    digest = sha256(raw).hexdigest()
    return {
        'schema_version': 1, 'case_id': 'PH-' + digest[:10].upper(),
        'analyzed_at': datetime.now(timezone.utc).isoformat(),
        'email_sha256': digest, 'size_bytes': len(raw),
        'subject': subject, 'from': sender, 'to': str(message.get('To', '')),
        'reply_to': reply, 'date': str(message.get('Date', '')), 'message_id': str(message.get('Message-ID', '')),
        'received': [str(v) for v in message.get_all('Received', [])],
        'authentication': auth, 'authentication_headers': auth_headers,
        'score': score, 'risk': level, 'findings': findings,
        'urls': [{'value': defang(u), 'host': defang(hostname(u))} for u in urls],
        'attachments': attachments, 'body_preview': defang(body[:18000]),
        'limitations': ['Heuristic score is a review priority, not a probability or verdict.', 'Authentication-Results are untrusted claims until validated against a trusted receiving gateway.', 'No DNS, reputation, sandbox, antivirus, or live SPF/DKIM/DMARC checks are performed.', 'Low risk does not mean safe. Subdomain relationships and brand ownership are not verified.'],
        'next_steps': ['Validate sender and authentication using trusted mail-gateway logs.', 'Review indicators in approved security tooling; do not open email links or attachments.', 'Check recipient exposure and related messages, then record your disposition.', 'Escalate suspected compromise under your incident-response procedure.']
    }
