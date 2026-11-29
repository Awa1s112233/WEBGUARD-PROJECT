from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urldefrag
import ipaddress
import socket

import requests

MAX_PAGES = 30
REQUEST_TIMEOUT = 5
MAX_HTML_BYTES = 500_000
USER_AGENT = "WebGuard-Recon/1.0"


class LinkParser(HTMLParser):
    """Extract ordinary HTML links."""

    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return

        href = dict(attrs).get("href")
        if href:
            self.links.append(href)


def is_public_or_local_lab_host(hostname):
    """Allow public and loopback hosts; reject other non-public hosts."""

    if not hostname:
        return False

    hostname = hostname.lower().rstrip(".")

    if hostname == "localhost":
        return True

    try:
        addresses = {ipaddress.ip_address(hostname)}
    except ValueError:
        try:
            addresses = {
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(
                    hostname, None, type=socket.SOCK_STREAM
                )
            }
        except (socket.gaierror, OSError):
            return False

    return bool(addresses) and all(
        address.is_global or address.is_loopback
        for address in addresses
    )


def get_origin(url):
    """Return normalized scheme, hostname and port."""

    parsed = urlparse(url)

    if parsed.scheme.lower() not in ("http", "https"):
        return None

    return (
        parsed.scheme.lower(),
        (parsed.hostname or "").lower(),
        parsed.port or (443 if parsed.scheme.lower() == "https" else 80),
    )


def validate_start_url(start_url):
    """Validate the target URL before making requests."""

    parsed = urlparse(start_url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("The target URL must include a hostname.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not supported.")

    try:
        parsed.port
    except ValueError as error:
        raise ValueError("The target URL has an invalid port.") from error

    if not is_public_or_local_lab_host(parsed.hostname):
        raise ValueError("Target host is not permitted by this discovery module.")

    return get_origin(start_url)


def same_origin(url, origin):
    """Check whether a URL belongs to the original target."""

    try:
        return get_origin(url) == origin
    except ValueError:
        return False


def discover_endpoints(start_url, max_pages=MAX_PAGES):
    """Discover same-origin links using ordinary HTML parsing."""

    origin = validate_start_url(start_url)

    if max_pages < 1:
        raise ValueError("max_pages must be at least 1.")

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    queue = [urldefrag(start_url)[0]]
    visited = set()
    results = []

    try:
        while queue and len(visited) < max_pages:
            current_url = queue.pop(0)

            if current_url in visited or not same_origin(current_url, origin):
                continue

            visited.add(current_url)

            try:
                response = session.get(
                    current_url,
                    timeout=REQUEST_TIMEOUT,
                    allow_redirects=False,
                    stream=True,
                )

                try:
                    status_code = response.status_code
                    content_type = response.headers.get("Content-Type", "")

                    results.append({
                        "url": current_url,
                        "status_code": status_code,
                        "content_type": content_type,
                    })

                    if (
                        status_code in (301, 302, 303, 307, 308)
                        or "text/html" not in content_type.lower()
                    ):
                        continue

                    body = response.raw.read(
                        MAX_HTML_BYTES, decode_content=True
                    )

                    parser = LinkParser()
                    parser.feed(body.decode("utf-8", errors="replace"))

                    for href in parser.links:
                        absolute_url = urldefrag(
                            urljoin(current_url, href)
                        )[0]

                        if (
                            same_origin(absolute_url, origin)
                            and absolute_url not in visited
                            and absolute_url not in queue
                        ):
                            queue.append(absolute_url)

                finally:
                    response.close()

            except requests.RequestException as error:
                results.append({
                    "url": current_url,
                    "status_code": None,
                    "content_type": None,
                    "error": str(error)[:300],
                })

    finally:
        session.close()

    return results


def discover_endpoints_browser(start_url, max_pages=MAX_PAGES):
    """Discover rendered links with Playwright on the target origin."""

    try:
        from playwright.sync_api import (
            sync_playwright,
            TimeoutError as PlaywrightTimeoutError,
        )
    except ImportError as error:
        raise RuntimeError(
            "Playwright is missing. Install it with "
            "'python -m pip install playwright'."
        ) from error

    origin = validate_start_url(start_url)

    if max_pages < 1:
        raise ValueError("max_pages must be at least 1.")

    queue = [urldefrag(start_url)[0]]
    visited = set()
    results = []

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)

        try:
            context = browser.new_context(
                user_agent=USER_AGENT,
                accept_downloads=False,
            )

            # Block external requests and non-web schemes.
            def guard_request(route):
                request_url = route.request.url

                if same_origin(request_url, origin):
                    route.continue_()
                else:
                    route.abort()

            context.route("**/*", guard_request)

            # Prevent navigation from following redirects to another origin.
            def guard_navigation(route):
                request_url = route.request.url

                if same_origin(request_url, origin):
                    route.continue_()
                else:
                    route.abort()

            context.route("**/*", guard_navigation)

            page = context.new_page()
            page.set_default_navigation_timeout(REQUEST_TIMEOUT * 1000)
            page.set_default_timeout(REQUEST_TIMEOUT * 1000)

            while queue and len(visited) < max_pages:
                current_url = queue.pop(0)

                if current_url in visited or not same_origin(current_url, origin):
                    continue

                visited.add(current_url)

                try:
                    response = page.goto(
                        current_url,
                        wait_until="domcontentloaded",
                        timeout=REQUEST_TIMEOUT * 1000,
                    )

                    final_url = page.url

                    if not same_origin(final_url, origin):
                        results.append({
                            "url": current_url,
                            "status_code": response.status if response else None,
                            "content_type": None,
                            "error": "Navigation left the target origin.",
                        })
                        continue

                    status_code = response.status if response else None
                    content_type = (
                        response.headers.get("content-type", "")
                        if response else ""
                    )

                    results.append({
                        "url": final_url,
                        "status_code": status_code,
                        "content_type": content_type,
                    })

                    links = page.locator("a[href]").evaluate_all(
                        "(elements) => elements.map(element => element.href)"
                    )

                    for link in links:
                        absolute_url = urldefrag(link)[0]

                        if (
                            same_origin(absolute_url, origin)
                            and absolute_url not in visited
                            and absolute_url not in queue
                        ):
                            queue.append(absolute_url)

                except PlaywrightTimeoutError:
                    results.append({
                        "url": current_url,
                        "status_code": None,
                        "content_type": None,
                        "error": "Browser navigation timed out.",
                    })

                except Exception as error:
                    results.append({
                        "url": current_url,
                        "status_code": None,
                        "content_type": None,
                        "error": str(error)[:300],
                    })

            context.close()

        finally:
            browser.close()

    return results


if __name__ == "__main__":
    target = "http://127.0.0.1:3000/"

    print("\nWebGuard: lightweight reconnaissance")
    print("-" * 40)

    for endpoint in discover_endpoints(target):
        print(endpoint)

    print("\nWebGuard: browser-based reconnaissance")
    print("-" * 40)

    for endpoint in discover_endpoints_browser(target):
        print(endpoint)
