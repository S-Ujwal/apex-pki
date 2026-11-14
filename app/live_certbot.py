"""Opt-in Certbot production renewal adapter. Disabled unless explicitly configured."""
import os, shutil, subprocess, ssl, socket
from datetime import datetime, timezone
from cryptography import x509

class LiveIntegrationError(RuntimeError):
    pass

def live_config():
    enabled = os.getenv('PKI_LIVE_ENABLED', '').lower() == 'true'
    cert_names = {x.strip() for x in os.getenv('PKI_LIVE_ALLOWED_CERT_NAMES', '').split(',') if x.strip()}
    hosts = {}
    for item in os.getenv('PKI_LIVE_CERT_HOSTS', '').split(','):
        if '=' in item:
            name, host = item.split('=', 1)
            hosts[name.strip()] = host.strip()
    token = os.getenv('PKI_LIVE_APPROVAL_TOKEN', '')
    binary = os.getenv('CERTBOT_BIN') or shutil.which('certbot')
    ready = enabled and bool(cert_names) and bool(token) and bool(binary) and all(n in hosts for n in cert_names)
    reason = 'Ready: Certbot adapter configured with an allowlist, approval token, and TLS verification host.' if ready else 'Disabled. Configure PKI_LIVE_ENABLED=true, PKI_LIVE_ALLOWED_CERT_NAMES, PKI_LIVE_CERT_HOSTS, PKI_LIVE_APPROVAL_TOKEN, and install Certbot.'
    return {'available': ready, 'approval_required': True, 'provider': 'Certbot / Let\'s Encrypt', 'reason': reason, 'allowed_cert_names': sorted(cert_names) if ready else []}

def renew_and_verify(cert_name: str):
    cfg = live_config()
    if not cfg['available'] or cert_name not in cfg['allowed_cert_names']:
        raise LiveIntegrationError('Live Certbot integration is not configured for this certificate name.')
    binary = os.getenv('CERTBOT_BIN') or shutil.which('certbot')
    # A staging renewal is run first. The real renewal command is only invoked after
    # the human-approved endpoint calls this function.
    dry = subprocess.run([binary, 'renew', '--cert-name', cert_name, '--dry-run', '--non-interactive'], capture_output=True, text=True, timeout=180)
    if dry.returncode != 0:
        raise LiveIntegrationError('Certbot dry-run failed: ' + (dry.stderr or dry.stdout)[-1200:])
    real = subprocess.run([binary, 'renew', '--cert-name', cert_name, '--non-interactive'], capture_output=True, text=True, timeout=180)
    if real.returncode != 0:
        raise LiveIntegrationError('Certbot renewal failed: ' + (real.stderr or real.stdout)[-1200:])
    host = os.getenv('PKI_LIVE_CERT_HOSTS', '')
    host_map = {}
    for item in host.split(','):
        if '=' in item:
            k, v = item.split('=', 1); host_map[k.strip()] = v.strip()
    hostname = host_map[cert_name]
    context = ssl.create_default_context()
    with socket.create_connection((hostname, 443), timeout=15) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls:
            der = tls.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)
    expiry = cert.not_valid_after_utc
    if expiry <= now:
        raise LiveIntegrationError('TLS verification failed: the certificate served by the host is expired.')
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = sans.get_values_for_type(x509.DNSName)
        if hostname not in names and not any(n.startswith('*.') and hostname.endswith(n[1:]) for n in names):
            raise LiveIntegrationError('TLS verification failed: served certificate SAN does not match configured hostname.')
    except x509.ExtensionNotFound:
        raise LiveIntegrationError('TLS verification failed: served certificate has no subject alternative names.')
    return {'status': 'resolved', 'provider': 'Certbot', 'certificate_name': cert_name, 'hostname': hostname,
            'verification': f'Public TLS endpoint verified for {hostname}; served certificate expires {expiry.isoformat()}.',
            'certbot_output': (real.stdout or 'Certbot renewal command completed.')[-1200:]}
