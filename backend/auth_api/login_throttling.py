import hashlib
import hmac
import json
import logging
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from django.conf import settings
from django_redis import get_redis_connection


logger = logging.getLogger(__name__)

# Account protection
FAILURE_WINDOW = 24 * 60 * 60       # 24 hours
COOLDOWN_DURATION = 2 * 60 * 60     # 2 hours
ACCOUNT_COOLDOWN_THRESHOLD = 5
CAPTCHA_THRESHOLD = 7

# IP monitoring and protection
IP_WINDOW = 15 * 60                 # 15 minutes
IP_DISTINCT_ACCOUNT_THRESHOLD = 30
IP_FAILED_ATTEMPT_THRESHOLD = 60
IP_THROTTLE_DURATION = 60           # 60 seconds


def _hash(value):
    """Create a keyed hash so stored identifiers are not plain emails/IPs."""
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        str(value).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _redis():
    return get_redis_connection("default")


def _account_keys(email):
    email_hash = _hash(email.strip().lower())

    return (
        f"rentiq:login:failures:{email_hash}",
        f"rentiq:login:cooldown:{email_hash}",
    )


def _ip_keys(ip):
    ip_hash = _hash(ip or "unknown")

    return (
        f"rentiq:login:ip:attempts:{ip_hash}",
        f"rentiq:login:ip:accounts:{ip_hash}",
        f"rentiq:login:ip:throttle:{ip_hash}",
    )


# Increment a counter and ensure it has an expiry.
INCREMENT_SCRIPT = """
local count = redis.call('INCR', KEYS[1])

if redis.call('TTL', KEYS[1]) == -1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end

return count
"""


# Atomically increment account failures and activate cooldown at threshold.
ACCOUNT_FAILURE_SCRIPT = """
local count = redis.call('INCR', KEYS[1])

if redis.call('TTL', KEYS[1]) == -1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end

if count == tonumber(ARGV[2]) then
    redis.call('SET', KEYS[2], '1', 'EX', ARGV[3])
end

return count
"""


# Record IP attempts and distinct targeted accounts in the same time window.
IP_FAILURE_SCRIPT = """
local attempts = redis.call('INCR', KEYS[1])

if redis.call('TTL', KEYS[1]) == -1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end

redis.call('SADD', KEYS[2], ARGV[2])

if redis.call('TTL', KEYS[2]) == -1 then
    redis.call('EXPIRE', KEYS[2], ARGV[1])
end

local distinct_accounts = redis.call('SCARD', KEYS[2])

if attempts >= tonumber(ARGV[3])
and distinct_accounts >= tonumber(ARGV[4]) then
    redis.call('SET', KEYS[3], '1', 'EX', ARGV[5])
end

return {attempts, distinct_accounts}
"""


def get_failure_count(email):
    failure_key, _ = _account_keys(email)
    return int(_redis().get(failure_key) or 0)


def is_cooldown_active(email):
    _, cooldown_key = _account_keys(email)
    return bool(_redis().exists(cooldown_key))


def requires_captcha(email):
    return get_failure_count(email) >= CAPTCHA_THRESHOLD


def is_ip_rate_limited(ip):
    _, _, throttle_key = _ip_keys(ip)
    return bool(_redis().exists(throttle_key))


def record_failed_login(email, ip):
    redis = _redis()

    failure_key, cooldown_key = _account_keys(email)
    attempts_key, accounts_key, throttle_key = _ip_keys(ip)

    # Account counter and 2-hour cooldown are updated atomically.
    account_failures = int(redis.eval(
        ACCOUNT_FAILURE_SCRIPT,
        2,
        failure_key,
        cooldown_key,
        FAILURE_WINDOW,
        ACCOUNT_COOLDOWN_THRESHOLD,
        COOLDOWN_DURATION,
    ))

    # IP counters and temporary throttle are updated atomically.
    redis.eval(
        IP_FAILURE_SCRIPT,
        3,
        attempts_key,
        accounts_key,
        throttle_key,
        IP_WINDOW,
        _hash(email.strip().lower()),
        IP_FAILED_ATTEMPT_THRESHOLD,
        IP_DISTINCT_ACCOUNT_THRESHOLD,
        IP_THROTTLE_DURATION,
    )

    return account_failures


def clear_login_failures(email):
    failure_key, cooldown_key = _account_keys(email)
    _redis().delete(failure_key, cooldown_key)


def verify_recaptcha(token):
    secret = getattr(settings, "RECAPTCHA_SECRET_KEY", "")

    if not token or not secret:
        return False

    data = urlencode({
        "secret": secret,
        "response": token,
    }).encode()

    request = Request(
        "https://www.google.com/recaptcha/api/siteverify",
        data=data,
    )

    try:
        with urlopen(request, timeout=5) as response:
            result = json.loads(response.read().decode())

        return result.get("success", False)

    except Exception:
        logger.exception("reCAPTCHA verification failed.")
        return False
