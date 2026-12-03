from . import PLATFORM_NAME, PLUGIN_VERSION, RELAY_URL_ENV
from .hooks import relay_url_from_env
from .keys import load_or_create_keys
from .payload import PAYLOAD_VERSION


class RelayNotConfigured(ValueError):
    pass


def pairing_body() -> dict:
    relay_url = relay_url_from_env()
    if not relay_url:
        raise RelayNotConfigured(f"{RELAY_URL_ENV} is not set on this host")
    keys = load_or_create_keys()
    return {
        "relay_url": relay_url,
        "install_key": keys.install_key,
        "preview_key": keys.preview_key_b64,
        "platform": PLATFORM_NAME,
        "payload_version": PAYLOAD_VERSION,
        "plugin_version": PLUGIN_VERSION,
    }
