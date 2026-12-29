"""Screenshots of wireless controller web pages. Only monitoring pages are opened.

Nothing is applied, saved or deleted on a controller. The only buttons pressed are the
login button and OK or Close on notices that cover the page.
"""

import asyncio
import re
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from PIL import Image, ImageDraw, ImageFont
from playwright.async_api import async_playwright

from settings import ZONE

# (title in the document, Catalyst 9800 route, AireOS menu path)
CLIENTS, REDUNDANCY = "clientControl", "webui-ng/system/system-mon"
CAPTURES = [
    ("Capture Dashboard {name}", "dashboard", ["MONITOR", "Summary"]),
    ("Capture Client {name}", CLIENTS, ["MONITOR", "Clients"]),
    ("Capture AP Statistics", "statistics", ["MONITOR", "Statistics", "AP Join"]),
    (
        "Capture MAP Server Statistic",
        "webui-ng/wireless-monitoring/fabric-mon",
        ["CONTROLLER", "Fabric Configuration", "Control Plane"],
    ),
    (
        "Capture Redundancy WLC (SSO)",
        REDUNDANCY,
        ["MONITOR", "Redundancy", "Summary@last"],
    ),
]
VIEW = {"width": 1600, "height": 900}
ATTEMPTS = 3
SPEED = 1  # Tests shorten the waits for a simulated controller.
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Page text and input values: AireOS shows its client table in read-only inputs.
TEXT_JS = """() => (document.body ? document.body.innerText : '') + ' ' +
  [...document.querySelectorAll('input:not([type=password])')].map(i => i.value || '').join(' ')"""
VISIBLE_JS = """e => { const r = e.getBoundingClientRect(), s = getComputedStyle(e);
  return r.width > 8 && r.height > 8 && s.display !== 'none' && s.visibility !== 'hidden' && +s.opacity > 0.05; }"""
# Notices such as password lifetime. "Do not show again" is never ticked.
DISMISS_JS = """() => { let n = 0;
  for (const b of document.querySelectorAll('button, input[type=button]')) {
    const t = (b.innerText || b.value || '').trim(), r = b.getBoundingClientRect();
    if ((t === 'OK' || t === 'Close') && b.offsetParent !== null && r.width > 0 && r.height > 0) { b.click(); n++; }
  }
  return n; }"""
SPINNERS = ".k-loading-mask, .k-loading-image, .k-overlay, .modal-backdrop, [class*=spinner], [class*=loader], .loading-overlay"
BUSY_JS = f"() => [...document.querySelectorAll('{SPINNERS}')].some({VISIBLE_JS})"
# The 9800 spinner can stay forever on a busy controller although every widget is filled.
UNVEIL_JS = f"""() => {{
  for (const e of document.querySelectorAll('{SPINNERS}')) {{
    if (!({VISIBLE_JS})(e)) continue;
    e.style.display = 'none';
    for (let a = e.parentElement; a && a !== document.body; a = a.parentElement) {{
      const s = getComputedStyle(a), b = a.getBoundingClientRect();
      if (['fixed', 'absolute'].includes(s.position) && b.width > innerWidth / 2 && b.height > innerHeight / 2) {{ a.style.display = 'none'; break; }}
    }}
  }} }}"""
TIDY_JS = """() => {
  const tips = ['Click here for Interactive Help', 'Unleash the Power'];
  for (const el of document.querySelectorAll('body *')) {
    const t = (el.innerText || '').trim();
    if (!t || t.length > 120 || !tips.some(p => t.startsWith(p))) continue;
    for (let n = el; n && n !== document.body; n = n.parentElement)
      if (['fixed', 'absolute'].includes(getComputedStyle(n).position)) { n.style.display = 'none'; break; }
  }
  window.scrollTo(0, 0);
  for (const el of document.querySelectorAll('*')) if (el.scrollTop > 0) el.scrollTop = 0; }"""
AIREOS_CLIENTS_JS = """() => [...document.querySelectorAll('tr')].map(tr =>
  [...tr.querySelectorAll('td')].map(td => { const i = td.querySelector('input'); return (i ? i.value : td.innerText).trim(); })
).filter(r => r.length >= 9 && /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i.test(r[0]))"""


class PageError(Exception):
    """A reason that is safe to show. Browser errors can include addresses or input."""


def address(device):
    return "https://" + device["ip"]


def font(size):
    return ImageFont.truetype(
        str(Path(__file__).parent / "pm" / "CascadiaMono.ttf"), size
    )


def stamp(path, device):
    """Write the capture time on the image, in place of a clock command."""
    now = datetime.now(ZoneInfo(ZONE))
    text = f"{device['hostname']} {device['ip']} | captured {now:%d/%m/%Y %H:%M:%S %Z} | Netroku"
    image = Image.open(path).convert("RGB")
    draw = ImageDraw.Draw(image)
    left, top, right, bottom = draw.textbbox((0, 0), text, font=font(15))
    width, height = right - left + 18, bottom - top + 12
    x, y = image.width - width - 8, image.height - height - 8
    draw.rectangle([x, y, x + width, y + height], fill=(17, 17, 17))
    draw.text((x + 9 - left, y + 6 - top), text, fill="white", font=font(15))
    image.save(path)


def blank(path, box):
    image = Image.open(path).convert("L").crop(box).resize((160, 90))
    pixels = image.tobytes()
    mean = sum(pixels) / len(pixels)
    return sum((p - mean) ** 2 for p in pixels) / len(pixels) < 5


def draw_ping(path, lines):
    """Add the output of a real ping to a client as a terminal window."""
    image = Image.open(path).convert("RGB")
    draw = ImageDraw.Draw(image)
    width = max(560, max(draw.textlength(line, font=font(14)) for line in lines) + 30)
    height = 50 + 19 * len(lines)
    x, y = int(image.width * 0.36), int(image.height * 0.32)
    if y + height > image.height - 50:
        y = max(10, image.height - 50 - height)
    draw.rectangle([x + 4, y + 4, x + width + 4, y + height + 4], fill=(60, 60, 60))
    draw.rectangle(
        [x, y, x + width, y + height], fill=(12, 12, 12), outline=(90, 90, 90)
    )
    draw.rectangle([x, y, x + width, y + 26], fill=(45, 45, 48))
    draw.text((x + 10, y + 5), "Ping from Netroku", fill=(230, 230, 230), font=font(13))
    for i, line in enumerate(lines):
        color = (120, 220, 120) if line.startswith("$ ") else (215, 215, 215)
        draw.text((x + 12, y + 36 + i * 19), line, fill=color, font=font(14))
    image.save(path)


def client_addresses(text, controller):
    found = []
    for ip in IP.findall(text):
        if (
            ip != controller
            and not ip.startswith(("169.254.", "0.", "127.", "255."))
            and not ip.endswith((".0", ".255"))
            and all(int(part) <= 255 for part in ip.split("."))
            and ip not in found
        ):
            found.append(ip)
    return found


async def ping(ip, count, wait):
    process = await asyncio.create_subprocess_exec(
        *("ping", "-c", str(count), "-W", str(wait), ip),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output, _ = await process.communicate()
    return process.returncode == 0, output.decode(errors="replace")


async def ping_client(addresses):
    """Terminal lines for the first client that answers. Many laptops block ping."""
    if not addresses:
        return []
    target = addresses[0]
    try:
        for ip in addresses[:12]:
            if (await ping(ip, 1, 1))[0]:
                target = ip
                break
        _, output = await ping(target, 4, 2)
    except OSError:
        return []  # This worker has no ping command.
    now = datetime.now(ZoneInfo(ZONE))
    return [
        f"$ ping -c 4 {target}",
        *(line for line in output.splitlines() if line.strip()),
        "$ date",
        f"{now:%a %d %b %Y %H:%M:%S %Z}",
    ]


async def pause(page, milliseconds):
    await page.wait_for_timeout(milliseconds * SPEED)


async def settle(page, milliseconds):
    try:
        await page.wait_for_load_state("networkidle", timeout=20000 * SPEED)
    except Exception:
        pass
    await pause(page, milliseconds)


async def save(page, device, path, clients):
    await page.screenshot(path=str(path))
    if clients is not None:
        lines = await ping_client(client_addresses(clients, device["ip"]))
        if lines:
            draw_ping(path, lines)
    stamp(path, device)


# Catalyst 9800
async def ready(page, seconds):
    """Wait until no notice or spinner covers the page."""
    for _ in range(seconds):
        try:
            covered = await page.evaluate(DISMISS_JS) or await page.evaluate(BUSY_JS)
        except Exception:
            covered = True
        if not covered:
            return True
        await pause(page, 1000)
    return False


async def open_9800(page, device, route):
    await page.goto(
        f"{address(device)}/webui/#/{route}",
        wait_until="domcontentloaded",
        timeout=60000,
    )
    await settle(page, 9000 if route == "dashboard" else 6000)
    await ready(page, 20)
    if route == REDUNDANCY:
        await page.get_by_text("Redundancy", exact=True).first.click(timeout=15000)
        await settle(page, 4000)
        await ready(page, 15)
    await pause(page, 1500)
    if not await ready(page, 10):  # Notices can appear late.
        await page.evaluate(UNVEIL_JS)
        await pause(page, 800)
    await page.evaluate(TIDY_JS)


async def capture_9800(page, device, folder):
    await page.goto(
        f"{address(device)}/webui/", wait_until="domcontentloaded", timeout=45000
    )
    await page.fill("#username", device["username"])
    await page.fill("#password", device["password"])
    await page.click("#login")
    try:
        await page.wait_for_url("**/webui/#/**", timeout=45000 * SPEED)
    except Exception:
        pass
    await settle(page, 2000)
    password = page.locator("#password")
    if await password.count() and await password.first.is_visible():
        raise PageError("The web page rejected the login")
    await pause(page, 3000)
    await ready(page, 20)
    for i, (title, route, _) in enumerate(CAPTURES):
        path = folder / f"{i}.png"
        for _ in range(ATTEMPTS):
            await open_9800(page, device, route)
            clients = await page.evaluate(TEXT_JS) if route == CLIENTS else None
            await save(page, device, path, clients)
            if not blank(path, (250, 120, 1600, 800)):
                break
        else:
            raise PageError(f"{title.format(name=device['hostname'])} stayed empty")
        yield title.format(name=device["hostname"]), path


# AireOS
async def click_menu(page, text):
    last = text.endswith("@last")
    text = text.removesuffix("@last")
    for _ in range(8):
        found = []
        for frame in page.frames:
            try:
                for link in await frame.locator("a", has_text=text).all():
                    if (await link.inner_text()).strip() == text:
                        if await link.is_visible():
                            found.append(link)
            except Exception:
                continue  # The frame was replaced while it was read.
        if found:
            await found[-1 if last else 0].click(timeout=8000)
            await pause(page, 2500)
            return
        await pause(page, 2000)
    raise PageError(f"The menu {text} was not found")


async def aireos_content(page):
    """The content frame once it is loaded and filled, else None."""
    for _ in range(30):
        frame = page.frame(name="content")
        try:
            if frame and await frame.evaluate("document.readyState") == "complete":
                if len((await frame.evaluate(TEXT_JS)).strip()) > 40:
                    await pause(page, 2000)
                    return frame
        except Exception:
            pass
        await pause(page, 1000)
    return None


async def capture_aireos(page, device, folder):
    async def open_menu():
        await page.goto(
            f"{address(device)}/screens/frameset.html",
            wait_until="domcontentloaded",
            timeout=45000,
        )
        await settle(page, 3000)

    await open_menu()
    if len(page.frames) < 2:
        raise PageError("The web page rejected the login")
    for i, (title, route, menu) in enumerate(CAPTURES):
        path = folder / f"{i}.png"
        for attempt in range(ATTEMPTS):
            if attempt:
                await open_menu()
            for item in menu:
                await click_menu(page, item)
            await settle(page, 3000)
            frame = await aireos_content(page)
            clients = None
            if route == CLIENTS:
                clients = await frame.evaluate(TEXT_JS) if frame else ""
            await save(page, device, path, clients)
            if frame and not blank(path, (200, 120, 1600, 800)):
                break
        else:
            raise PageError(f"{title.format(name=device['hostname'])} stayed empty")
        yield title.format(name=device["hostname"]), path


async def aireos_clients(page, device):
    """Client table rows, which the AireOS command line does not list with addresses."""
    for _ in range(ATTEMPTS):
        try:
            await page.goto(
                f"{address(device)}/screens/apf/mobile_station_list.html",
                wait_until="domcontentloaded",
                timeout=90000,
            )
            await settle(page, 2000)
            rows = await page.evaluate(AIREOS_CLIENTS_JS)
            if rows or "Entries" in await page.evaluate(TEXT_JS):
                return rows
        except Exception:
            continue
    return None


async def capture(browser, device, folder):
    """{shots, error, clients} for one controller. A failed run is repeated once."""
    aireos = device["device_type"] == "cisco_wlc"
    folder.mkdir()
    options = dict(
        # Controllers normally use a self-signed certificate.
        ignore_https_errors=True,
        viewport=VIEW,
        locale="en-US",
        timezone_id=ZONE,
    )
    if aireos:
        options["http_credentials"] = {
            "username": device["username"],
            "password": device["password"],
            "origin": address(device),
        }
    result = {"shots": [], "error": "", "clients": None}
    for _ in range(2):
        result["shots"], result["error"] = [], ""
        context = await browser.new_context(**options)
        # WalkMe draws help pop-ups over the 9800 pages.
        await context.route(
            lambda url: "walkme" in url.lower(), lambda route: route.abort()
        )
        try:
            page = await context.new_page()
            pages = capture_aireos if aireos else capture_9800
            async for shot in pages(page, device, folder):
                result["shots"].append(shot)
            if aireos:
                result["clients"] = await aireos_clients(page, device)
            return result
        except PageError as exc:
            result["error"] = str(exc)
        except Exception:
            result["error"] = "The web page could not be opened or read"
        finally:
            await context.close()
    return result


async def capture_all(devices, workers, folder):
    limit = asyncio.Semaphore(workers)
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch()

        async def one(index, device):
            async with limit:
                return await capture(browser, device, Path(folder) / str(index))

        try:
            return await asyncio.gather(*(one(i, d) for i, d in enumerate(devices)))
        finally:
            await browser.close()


def screenshots(devices, workers, folder):
    try:
        return asyncio.run(capture_all(devices, workers, folder))
    except Exception:
        error = "The browser did not start on the worker"
        return [{"shots": [], "error": error, "clients": None} for _ in devices]
