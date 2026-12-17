from __future__ import annotations

import ipaddress
import re
import html
import json
import mimetypes
import urllib.request
import urllib.error
import threading
import time
import subprocess
import socket
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urljoin

import yt_dlp
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DOWNLOAD_DIR = BASE_DIR / "downloads"
DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)

JOBS: dict[str, dict[str, Any]] = {}
JOBS_LOCK = threading.Lock()
RATE_LOCK = threading.Lock()
RATE_BUCKETS: dict[str, list[float]] = {}
MAX_ACTIVE_JOBS = 1  # conservative for free 512 MB instances
JOB_TTL_SECONDS = 900
JOB_MAX_RUNTIME_SECONDS = 1800
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
MUSIC_HOSTS = {"soundcloud.com", "on.soundcloud.com", "music.youtube.com", "bandcamp.com", "audiomack.com"}
SPOTIFY_HOSTS = {"spotify.com", "open.spotify.com"}

# Only public source pages from known platforms may be submitted by visitors.
# CDN hosts are intentionally NOT included here: they are discovered internally
# by extractors and must be handled by the outbound-network safety layer.
ALLOWED_SOURCE_HOSTS = {
    "youtube.com", "youtu.be", "youtube-nocookie.com",
    "tiktok.com", "tiktokv.com",
    "x.com", "twitter.com", "t.co",
    "pinterest.com", "pin.it",
    "instagram.com", "threads.net",
    "facebook.com", "fb.watch",
    "reddit.com", "redd.it",
    "discord.com", "discord.gg", "discordapp.com", "cdn.discordapp.com", "media.discordapp.net",
    "soundcloud.com", "on.soundcloud.com", "bandcamp.com", "audiomack.com",
    "spotify.com",
    "tumblr.com", "twitch.tv", "vimeo.com", "dailymotion.com",
    "imgur.com", "giphy.com", "tenor.com", "t.me",
    # Common official media CDNs returned by the allowlisted extractors.
    "ytimg.com", "twimg.com", "pinimg.com", "cdninstagram.com", "fbcdn.net",
}


def is_music_service(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    return any(host == domain or host.endswith("." + domain) for domain in MUSIC_HOSTS)


def is_spotify(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    return host == "spotify.com" or host.endswith(".spotify.com")

app = FastAPI(title="REIMU Public", version="9.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.middleware("http")
async def public_security_middleware(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/") and request.method in {"POST", "PUT", "PATCH"}:
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > 65536:
                    return Response("Request body too large", status_code=413)
            except ValueError:
                return Response("Invalid Content-Length", status_code=400)
        # Use the transport peer address; never trust arbitrary X-Forwarded-For
        # supplied by a visitor. Render's proxy topology may require adjustment.
        ip = request.client.host if request.client else "unknown"
        bucket_key = f"{ip}:{path}"
        now = time.time()
        limits = (10, 600) if path in {"/api/analyze", "/api/assets/analyze"} else (3, 600)
        limit, window = limits
        with RATE_LOCK:
            events = [t for t in RATE_BUCKETS.get(bucket_key, []) if now - t < window]
            if len(events) >= limit:
                return Response("Too many requests", status_code=429, headers={"Retry-After": "60"})
            events.append(now)
            RATE_BUCKETS[bucket_key] = events
            if len(RATE_BUCKETS) > 5000:
                for key in list(RATE_BUCKETS)[:1000]:
                    RATE_BUCKETS.pop(key, None)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' https: data: blob:; media-src 'self' https: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store" if path.startswith("/api/") else "public, max-age=300"
    return response


class AnalyzeRequest(BaseModel):
    url: str = Field(min_length=8, max_length=4096)
    content_type: str = "auto"


class DownloadRequest(BaseModel):
    url: str = Field(min_length=8, max_length=4096)
    format_id: str = "best"
    content_type: str = "auto"
    audio_only: bool = False


class AssetAnalyzeRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    asset_type: str = Field(default="avatar", pattern="^(avatar|banner|emoji|sticker)$")


class ThumbnailRequest(BaseModel):
    url: str = Field(min_length=8, max_length=4096)


def validate_url(raw_url: str) -> str:
    url = raw_url.strip()
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(400, "Укажи полную ссылку, начинающуюся с http:// или https://")
    if parsed.username is not None or parsed.password is not None:
        raise HTTPException(400, "Ссылки со встроенными логином и паролем запрещены.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise HTTPException(400, "Некорректный порт в ссылке.") from exc
    if port not in (None, 80, 443):
        raise HTTPException(400, "Нестандартные сетевые порты не поддерживаются.")

    host = parsed.hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".home", ".lan")):
        raise HTTPException(400, "Локальные адреса не поддерживаются.")
    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            raise HTTPException(400, "Внутренние и локальные IP-адреса не поддерживаются.")
    except ValueError:
        # DNS names are checked too: a public-looking hostname must not resolve
        # to loopback, private, link-local, multicast, or reserved addresses.
        try:
            resolved = socket.getaddrinfo(host, port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise HTTPException(400, "Не удалось безопасно определить адрес сервера ссылки.") from exc
        if not resolved or any(not ipaddress.ip_address(item[4][0].split("%", 1)[0]).is_global for item in resolved):
            raise HTTPException(400, "Ссылка ведёт на внутренний или недопустимый сетевой адрес.")
    return url


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate each HTTP redirect target before urllib connects to it."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl)
        validate_url(target)
        return super().redirect_request(req, fp, code, msg, headers, target)


def safe_urlopen(req, timeout: int = 30):
    return urllib.request.build_opener(SafeRedirectHandler()).open(req, timeout=timeout)


def validate_submitted_url(raw_url: str) -> str:
    """Validate a visitor-provided source URL against the strict platform allowlist."""
    url = validate_url(raw_url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise HTTPException(400, "Некорректное доменное имя.") from exc
    if not any(host == domain or host.endswith("." + domain) for domain in ALLOWED_SOURCE_HOSTS):
        raise HTTPException(400, "Этот источник пока не поддерживается REIMU. Разрешены только проверенные платформы.")
    return url


def cleanup_expired_jobs() -> None:
    now = time.time()
    expired: list[tuple[str, str | None]] = []
    with JOBS_LOCK:
        for job_id, job in list(JOBS.items()):
            age = now - float(job.get("created", now))
            status = job.get("status")
            is_active = status in {"queued", "downloading", "processing"}
            expired_by = JOB_MAX_RUNTIME_SECONDS if is_active else JOB_TTL_SECONDS
            if age > expired_by:
                expired.append((job_id, job.get("path")))
                JOBS.pop(job_id, None)
    for job_id, stored_path in expired:
        folder = DOWNLOAD_DIR / job_id
        try:
            if folder.exists():
                import shutil
                shutil.rmtree(folder, ignore_errors=True)
            elif stored_path:
                Path(stored_path).unlink(missing_ok=True)
        except Exception:
            pass


def reserve_job(job_id: str, url: str, format_id: str, audio_only: bool) -> None:
    cleanup_expired_jobs()
    with JOBS_LOCK:
        active = sum(1 for job in JOBS.values() if job.get("status") in {"queued", "downloading", "processing"})
        if active >= MAX_ACTIVE_JOBS:
            raise HTTPException(503, "Сервер занят. Попробуй повторить позже.", headers={"Retry-After": "30"})
        JOBS[job_id] = {"status": "queued", "progress": 0, "created": time.time(), "filename": None, "error": None}


def ydl_options() -> dict[str, Any]:
    # Не задаём player_client вручную: yt-dlp сам выбирает доступные клиенты.
    # Deno + yt-dlp-ejs обнаруживаются автоматически, если установлены.
    return {
        "quiet": True,
        "no_warnings": True,
        "noplaylist": True,
        "restrictfilenames": True,
        "socket_timeout": 30,
        "retries": 3,
        "fragment_retries": 3,
        "file_access_retries": 3,
        "max_filesize": MAX_DOWNLOAD_BYTES,
        "max_downloads": 1,
        "concurrent_fragment_downloads": 1,
        "match_filter": yt_dlp.utils.match_filter_func("duration <= 1800"),
        # Never allow yt-dlp to interpret a submitted URL as a local file.
        "enable_file_urls": False,
        "allowed_protocols": ["http", "https", "m3u8", "m3u8_native", "http_dash_segments", "dash"],
    }


def safe_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def compact_formats(info: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one clean selectable option per resolution, never raw format rows."""
    if info.get("_reimu_direct_url"):
        return info.get("formats") or [{"format_id": "direct", "label": "Исходный файл", "height": None, "kind": info.get("_reimu_kind", "image"), "filesize": None}]
    heights: set[int] = set()
    for item in info.get("formats") or []:
        if not isinstance(item, dict):
            continue
        if item.get("vcodec") in (None, "none"):
            continue
        height = safe_int(item.get("height"))
        if height and 0 < height <= 8640:
            heights.add(height)

    options: list[dict[str, Any]] = [{
        "format_id": "best",
        "label": "Лучшее доступное качество",
        "height": None,
        "kind": "video",
        "filesize": None,
    }]

    for height in sorted(heights, reverse=True):
        # Prefer a progressive file where available; otherwise merge video + audio.
        selector = (
            f"best[height<={height}]/"
            f"bestvideo*[height<={height}]+bestaudio/"
            f"best[height<={height}]"
        )
        options.append({
            "format_id": selector,
            "label": f"До {height}p",
            "height": height,
            "kind": "video",
            "filesize": None,
        })

    return options[:25]


def twitter_status_id(url: str) -> str | None:
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    if host not in {"x.com", "twitter.com", "mobile.twitter.com", "fixupx.com", "vxtwitter.com"}:
        return None
    match = re.search(r"/status/(\d+)", urlparse(url).path)
    return match.group(1) if match else None


def twitter_syndication_metadata(url: str) -> dict[str, Any]:
    """Read public X syndication metadata, tolerating its different response shapes."""
    status_id = twitter_status_id(url)
    if not status_id:
        return {}
    endpoint = f"https://cdn.syndication.twimg.com/tweet-result?id={status_id}&lang=en"
    request = urllib.request.Request(endpoint, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125 Safari/537.36",
        "Accept": "application/json,text/plain,*/*",
    })
    try:
        with safe_urlopen(request, timeout=12) as response:
            payload = json.loads(response.read(3_000_000).decode("utf-8", "replace"))
        kinds: list[str] = []
        variants: list[dict[str, Any]] = []
        pending: list[Any] = [payload]
        while pending:
            node = pending.pop()
            if isinstance(node, dict):
                media_type = str(node.get("type") or node.get("media_type") or "").lower()
                if media_type and media_type not in kinds:
                    kinds.append(media_type)
                video_info = node.get("video_info") or node.get("videoInfo") or {}
                if isinstance(video_info, dict):
                    for variant in video_info.get("variants") or []:
                        if isinstance(variant, dict) and variant.get("url"):
                            variants.append(variant)
                for key, value in node.items():
                    if isinstance(value, (dict, list)):
                        pending.append(value)
            elif isinstance(node, list):
                pending.extend(node)
        # Deduplicate CDN variants while retaining bitrate and content type.
        unique: dict[str, dict[str, Any]] = {}
        for variant in variants:
            unique[str(variant.get("url"))] = variant
        return {
            "media_types": kinds,
            "variants": list(unique.values()),
            "title": payload.get("text") or payload.get("full_text") or "",
        }
    except Exception:
        return {}


def enrich_twitter_info(info: dict[str, Any], url: str) -> dict[str, Any]:
    if not twitter_status_id(url):
        return info
    syndication = twitter_syndication_metadata(url)
    media_types = syndication.get("media_types") or []
    if "animated_gif" in media_types:
        info["_reimu_twitter_media_type"] = "animated_gif"
    elif media_types:
        info["_reimu_twitter_media_type"] = media_types[0]
    if syndication.get("variants"):
        info["_reimu_twitter_variants"] = syndication["variants"]
    if syndication.get("title") and not info.get("description"):
        info["description"] = syndication["title"]
    return info


def is_twitter_animated_gif(info: dict[str, Any], url: str = "") -> bool:
    """Detect X GIFs even when yt-dlp exposes only their MP4 transport stream."""
    extractor = str(info.get("extractor_key") or info.get("extractor") or "").lower()
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    is_x = "twitter" in extractor or host in {"x.com", "twitter.com", "mobile.twitter.com", "fixupx.com", "vxtwitter.com"}
    if not is_x:
        return False
    if str(info.get("_reimu_twitter_media_type") or "").lower() in {"animated_gif", "gif"}:
        return True
    formats = [f for f in (info.get("formats") or []) if isinstance(f, dict)]
    for fmt in formats:
        marker = " ".join(str(fmt.get(k) or "") for k in ("format_id", "format_note", "format", "format_name", "format_desc")).lower()
        if "gif" in marker and fmt.get("vcodec") not in (None, "none"):
            return True
    # Search metadata fields, including nested structures and alternate extractor keys.
    pending = [info]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                key_text = str(key).lower().replace("-", "_")
                value_text = str(value).lower() if not isinstance(value, (dict, list)) else ""
                if (key_text in {"type", "media_type", "content_type", "ext_tw_video_type"}
                        and ("animated_gif" in value_text or value_text == "gif")):
                    return True
                if isinstance(value, (dict, list)):
                    pending.append(value)
        elif isinstance(node, list):
            pending.extend(v for v in node if isinstance(v, (dict, list)))
    return False


def classify_media(info: dict[str, Any], url: str = "") -> str:
    """Infer the actual downloadable media type from extracted formats, not just the host."""
    ext = str(info.get("ext") or info.get("_reimu_ext") or "").lower()
    mime = str(info.get("mime_type") or info.get("http_headers", {}).get("Content-Type") or "").lower()
    path = urlparse(url).path.lower()
    formats = [f for f in (info.get("formats") or []) if isinstance(f, dict)]
    # X/Twitter GIFs are delivered as short MP4 videos. Keep them as MP4:
    # do not route them through the GIF conversion pipeline.
    if is_twitter_animated_gif(info, url):
        return "video"
    # Some X posts expose only a generic "http" format with ext=mp4 and
    # missing codec metadata. A real downloadable MP4 URL is still video.
    if twitter_status_id(url) and ext == "mp4" and any(
        isinstance(f, dict) and f.get("url") and str(f.get("ext") or "").lower() == "mp4"
        for f in formats
    ):
        return "video"
    # Native GIF files remain untouched.
    if (ext == "gif" or "image/gif" in mime or path.endswith(".gif")
            or any(str(f.get("ext") or "").lower() == "gif" for f in formats)):
        return "gif"
    if info.get("_reimu_kind") == "image":
        return "image"
    has_video = any(f.get("vcodec") not in (None, "none") for f in formats)
    has_audio = any(f.get("acodec") not in (None, "none") for f in formats)
    if has_video:
        return "video"
    if has_audio or info.get("acodec") not in (None, "none"):
        return "audio"
    if ext in {"jpg", "jpeg", "png", "webp", "avif", "bmp"} or mime.startswith("image/"):
        return "image"
    if info.get("_reimu_kind") == "video":
        return "video"
    return "unknown"


def probe_public_url(url: str) -> tuple[str, str]:
    url = validate_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}, method="HEAD")
    try:
        with safe_urlopen(req, timeout=15) as response:
            final = validate_url(response.geturl())
            return final, response.headers.get_content_type()
    except Exception:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Range": "bytes=0-0"})
        with safe_urlopen(req, timeout=15) as response:
            final = validate_url(response.geturl())
            return final, response.headers.get_content_type()


def resolve_asset(url_or_id: str, asset_type: str) -> dict[str, Any]:
    raw = url_or_id.strip()
    # Discord custom emoji/sticker IDs or canonical Discord object links.
    discord_match = re.search(r"(?:<a?:[A-Za-z0-9_]+:|/(?:emojis|stickers)/)(\d{15,22})", raw)
    if asset_type in {"emoji", "sticker"} and (discord_match or re.fullmatch(r"\d{15,22}", raw)):
        asset_id = discord_match.group(1) if discord_match else raw
        paths = ([f"https://cdn.discordapp.com/emojis/{asset_id}.gif", f"https://cdn.discordapp.com/emojis/{asset_id}.png"]
                 if asset_type == "emoji" else
                 [f"https://cdn.discordapp.com/stickers/{asset_id}.apng", f"https://cdn.discordapp.com/stickers/{asset_id}.png", f"https://cdn.discordapp.com/stickers/{asset_id}.gif"])
        last_error = None
        for candidate in paths:
            try:
                final, mime = probe_public_url(candidate)
                if mime.startswith(("image/", "application/octet-stream")):
                    return {"direct_url": final, "title": f"Discord {asset_type} {asset_id}", "mime_type": mime, "asset_type": asset_type}
            except Exception as exc:
                last_error = exc
        raise HTTPException(422, f"Не удалось найти публичный Discord {asset_type} с таким ID. Проверь ID и доступность объекта.") from last_error

    parsed = urlparse(raw if "://" in raw else "https://" + raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(400, "Вставь ссылку на профиль/пак или Discord ID.")
    url = validate_url(parsed.geturl())
    # Direct CDN/image/GIF URLs are the most reliable asset source.
    try:
        final, mime = probe_public_url(url)
        if mime.startswith("image/") or Path(urlparse(final).path).suffix.lower() in {".gif", ".png", ".jpg", ".jpeg", ".webp", ".avif"}:
            return {"direct_url": final, "title": Path(urlparse(final).path).name or f"Медиа {asset_type}", "mime_type": mime, "asset_type": asset_type}
    except Exception:
        pass

    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    is_youtube = host in {"youtube.com", "m.youtube.com", "music.youtube.com", "youtu.be"} or host.endswith(".youtube.com")

    # First ask yt-dlp for explicitly named profile/channel asset fields.
    profile_info = None
    try:
        with yt_dlp.YoutubeDL({**ydl_options(), "skip_download": True, "extract_flat": False}) as ydl:
            profile_info = ydl.extract_info(url, download=False)
    except Exception:
        profile_info = None

    candidate = None
    if isinstance(profile_info, dict):
        if asset_type == "banner":
            keys = ("channel_banner", "channel_banner_url", "profile_banner_url_https", "profile_banner_url",
                    "profile_banner", "banner_url", "header_image_url", "header_image", "cover_url")
            # YouTube sometimes nests banner image variants under a `banner` object.
            pending = [profile_info]
            while pending and not candidate:
                node = pending.pop()
                if isinstance(node, dict):
                    for key in keys:
                        value = node.get(key)
                        if isinstance(value, str) and value.startswith(("http://", "https://")):
                            candidate = value; break
                    if not candidate and is_youtube:
                        for key in ("banner", "channelBanner", "tvBanner", "mobileBanner", "bannerExternalUrl"):
                            value = node.get(key)
                            if isinstance(value, str) and value.startswith(("http://", "https://")):
                                candidate = value; break
                            if isinstance(value, dict):
                                variants=[]
                                stack=[value]
                                while stack:
                                    part=stack.pop()
                                    if isinstance(part,dict):
                                        u=part.get("url")
                                        if isinstance(u,str) and u.startswith(("http://","https://")):
                                            variants.append((safe_int(part.get("width")) or 0, safe_int(part.get("height")) or 0, u))
                                        stack.extend(v for v in part.values() if isinstance(v,(dict,list)))
                                    elif isinstance(part,list): stack.extend(part)
                                if variants:
                                    candidate=max(variants,key=lambda x:x[0]*x[1])[2]; break
                    pending.extend(value for value in node.values() if isinstance(value, (dict, list)))
                elif isinstance(node, list): pending.extend(value for value in node if isinstance(value, (dict, list)))
        else:
            keys = ("avatar", "avatar_url", "channel_thumbnail", "uploader_thumbnail", "profile_image", "profile_image_url", "thumbnail")
            pending=[profile_info]
            while pending and not candidate:
                node=pending.pop()
                if isinstance(node,dict):
                    for key in keys:
                        value=node.get(key)
                        if isinstance(value,str) and value.startswith(("http://","https://")):
                            candidate=value; break
                    pending.extend(v for v in node.values() if isinstance(v,(dict,list)))
                elif isinstance(node,list): pending.extend(v for v in node if isinstance(v,(dict,list)))

    # Public HTML metadata / embedded JSON. For YouTube, inspect banner-specific
    # JSON structures and never mistake the channel avatar or video thumbnail for a banner.
    final_url, _, meta = fetch_public_page(url)
    if not candidate and asset_type == "banner":
        candidate = (meta.get("profile_banner_url") or meta.get("profile_banner_url_https") or
                    meta.get("twitter:profile_banner") or meta.get("youtube:channel_banner"))
    if not candidate and asset_type == "avatar":
        candidate = meta.get("twitter:image") or meta.get("og:image:secure_url") or meta.get("og:image")
    image = candidate
    if not image:
        if asset_type == "banner" and is_youtube:
            raise HTTPException(422, "Не удалось найти именно шапку YouTube-канала. Укажи ссылку на страницу канала (не на видео); если баннер не опубликован или скрыт страницей, источник его не предоставляет.")
        raise HTTPException(422, "Страница не раскрывает публичную ссылку именно на этот ресурс. Для некоторых профилей нужны официальный API или авторизация; приватные данные не извлекаются.")
    direct = validate_url(urljoin(final_url, image))
    direct_final, mime = probe_public_url(direct)
    if not mime.startswith("image/"):
        raise HTTPException(422, "Найденная ссылка не является изображением.")
    return {"direct_url": direct_final, "title": meta.get("og:title") or f"Публичный ресурс: {asset_type}", "mime_type": mime, "asset_type": asset_type}


def twitter_syndication_info(url: str) -> dict[str, Any] | None:
    """Build a usable media record when yt-dlp cannot parse a public X GIF post."""
    if not twitter_status_id(url):
        return None
    data = twitter_syndication_metadata(url)
    kinds = [str(value).lower() for value in data.get("media_types") or []]
    variants = [v for v in data.get("variants") or [] if isinstance(v, dict) and v.get("url")]
    if "animated_gif" not in kinds or not variants:
        return None
    formats = []
    for index, variant in enumerate(variants):
        media_url = str(variant.get("url") or "")
        if not media_url.startswith(("https://", "http://")):
            continue
        formats.append({
            "format_id": f"xgif_{index}",
            "url": media_url,
            "ext": "mp4",
            "vcodec": "avc1",
            "acodec": "none",
            "height": safe_int(variant.get("height")),
            "tbr": safe_int(variant.get("bitrate")) or 0,
            "protocol": "https",
        })
    if not formats:
        return None
    return {
        "id": twitter_status_id(url),
        "title": (data.get("title") or "X animated GIF")[:180],
        "description": data.get("title") or "",
        "extractor": "Twitter",
        "extractor_key": "Twitter",
        "webpage_url": url,
        "formats": formats,
        "_reimu_twitter_media_type": "animated_gif",
        "_reimu_twitter_variants": data.get("variants") or [],
    }



def is_tiktok_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    return host == "tiktok.com" or host.endswith(".tiktok.com")


class _MusicalDownLinkParser(__import__("html.parser").parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                self.links.append(html.unescape(href.strip()))


def _find_json_value(data: Any, key: str) -> str | None:
    pending = [data]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            value = node.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
            pending.extend(v for v in node.values() if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            pending.extend(v for v in node if isinstance(v, (dict, list)))
    return None


def musicaldown_resolve(url: str) -> dict[str, str]:
    """Resolve MusicalDown's current public form flow to its HD MP4 proxy URL."""
    import base64
    import http.cookiejar
    from urllib.parse import parse_qs, urlencode

    base = "https://musicaldown.com"
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        SafeRedirectHandler(),
    )
    ua = "Mozilla/5.0 (Linux; Android 11) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
    common = {
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Origin": base,
        "Referer": base + "/en",
    }

    def request(path: str, fields: dict[str, str] | None = None, referer: str | None = None):
        headers = dict(common)
        if referer:
            headers["Referer"] = referer
        if fields is None:
            req = urllib.request.Request(base + path, headers=headers)
        else:
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
            headers["X-Requested-With"] = "XMLHttpRequest"
            headers["Accept"] = "application/json, text/javascript, */*; q=0.01"
            req = urllib.request.Request(base + path, data=urlencode(fields).encode(), headers=headers, method="POST")
        with opener.open(req, timeout=25) as response:
            body = response.read(2_500_000)
            return response.status, response.headers.get_content_type(), body.decode("utf-8", "replace"), response.geturl()

    status, _, _, landing = request("/en")
    if status != 200:
        raise RuntimeError(f"MusicalDown: страница вернула HTTP {status}.")

    def get_token(retry: bool = False) -> str:
        fields = {"action": "token", "lang": "en"}
        if retry:
            fields["retry"] = "1"
        _, _, body, _ = request("/verify", fields, landing)
        try:
            payload = json.loads(body)
        except Exception as exc:
            raise RuntimeError("MusicalDown не вернул JSON с токеном.") from exc
        value = _find_json_value(payload, "token")
        if not value:
            raise RuntimeError("MusicalDown не вернул токен проверки.")
        return value

    token = get_token()
    verify_fields = {"action": "submit", "url": url, "lang": "en", "token": token}
    try:
        _, _, verify_body, _ = request("/verify", verify_fields, landing)
    except urllib.error.HTTPError as exc:
        if exc.code != 403:
            raise
        token = get_token(retry=True)
        verify_fields["token"] = token
        _, _, verify_body, _ = request("/verify", verify_fields, landing)
    try:
        verify_data = json.loads(verify_body)
    except Exception as exc:
        raise RuntimeError("MusicalDown не вернул JSON с ticket.") from exc
    ticket = _find_json_value(verify_data, "ticket")
    if not ticket:
        detail = _find_json_value(verify_data, "message") or _find_json_value(verify_data, "error")
        raise RuntimeError("MusicalDown не выдал ticket" + (f": {detail}" if detail else "."))

    _, _, result_html, _ = request("/download", {"url": url, "lang": "en", "token": token, "ticket": ticket}, landing)
    parser = _MusicalDownLinkParser()
    parser.feed(result_html)
    candidates: list[dict[str, str]] = []
    for href in parser.links:
        if not href.startswith(("https://", "http://")):
            continue
        parsed = urlparse(href)
        if parsed.hostname != "fastdl.muscdn.app" or parsed.path != "/v3":
            continue
        jwt = parse_qs(parsed.query).get("token", [""])[0]
        parts = jwt.split(".")
        if len(parts) < 2:
            continue
        try:
            payload_part = parts[1] + "=" * (-len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_part.encode()).decode("utf-8", "replace"))
        except Exception:
            continue
        filename = str(payload.get("filename") or "")
        media_type = str(payload.get("type") or "").lower()
        if media_type == "video":
            candidates.append({"url": href, "filename": filename or "tiktok_video_HD"})

    hd = [item for item in candidates if "[hd]" in item["filename"].lower()]
    if not hd:
        raise RuntimeError("MusicalDown не предоставил отдельную HD-ссылку.")
    return hd[0]


def musicaldown_info(url: str) -> dict[str, Any]:
    resolved = musicaldown_resolve(url)
    title = re.sub(r"\s*\[HD\]\s*", "", resolved["filename"], flags=re.I).strip() or "TikTok video"
    return {
        "id": re.search(r"/video/(\d+)", urlparse(url).path).group(1) if re.search(r"/video/(\d+)", urlparse(url).path) else "tiktok",
        "title": title, "description": "", "extractor": "MusicalDown HD", "extractor_key": "MusicalDown",
        "webpage_url": url, "formats": [], "_reimu_kind": "video", "_reimu_musicaldown": True,
    }


def musicaldown_download(url: str, job_folder: Path, job_id: str) -> Path:
    resolved = musicaldown_resolve(url)
    media_url = resolved["url"]
    validate_url(media_url)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", resolved["filename"]).strip("._") or "tiktok_HD"
    if not name.lower().endswith(".mp4"):
        name += ".mp4"
    target = job_folder / name
    temp = target.with_suffix(target.suffix + ".part")
    req = urllib.request.Request(media_url, headers={
        "User-Agent": "Mozilla/5.0 (Linux; Android 11) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
        "Accept": "*/*", "Referer": "https://musicaldown.com/",
    })
    total_limit = MAX_DOWNLOAD_BYTES
    try:
        with safe_urlopen(req, timeout=60) as response:
            validate_url(response.geturl())
            total = safe_int(response.headers.get("Content-Length")) or 0
            if total > total_limit:
                raise RuntimeError("TikTok HD-файл превышает лимит 200 МБ.")
            downloaded = 0
            with temp.open("wb") as output:
                while True:
                    chunk = response.read(512 * 1024)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > total_limit:
                        raise RuntimeError("TikTok HD-файл превышает лимит 200 МБ.")
                    output.write(chunk)
                    update_progress(job_id, {"status": "downloading", "downloaded_bytes": downloaded, "total_bytes": total})
        if temp.stat().st_size < 12:
            raise RuntimeError("MusicalDown вернул слишком маленький файл.")
        with temp.open("rb") as media:
            header = media.read(12)
        if header[4:8] != b"ftyp":
            raise RuntimeError("MusicalDown вернул не MP4-файл.")
        temp.replace(target)
        return target
    except Exception:
        temp.unlink(missing_ok=True)
        raise

def extract_info(url: str) -> dict[str, Any]:
    options = ydl_options()
    options.update({"skip_download": True, "extract_flat": False})
    try:
        with yt_dlp.YoutubeDL(options) as ydl:
            info = ydl.extract_info(url, download=False)
        if not isinstance(info, dict):
            raise RuntimeError("Источник не вернул информацию о медиа.")
        return info
    except Exception as ytdlp_error:
        # X animated GIFs are sometimes available through the public syndication
        # endpoint even when yt-dlp and the public HTML page expose no media tags.
        syndication_info = twitter_syndication_info(url)
        if syndication_info:
            return syndication_info
        if is_tiktok_url(url):
            try:
                return musicaldown_info(url)
            except Exception:
                pass
        try:
            return metadata_fallback(url)
        except Exception as fallback_error:
            message = str(fallback_error).strip() or fallback_error.__class__.__name__
            original = str(ytdlp_error).strip()
            raise HTTPException(422, f"Не удалось получить медиа. {message[:420]}\n\nyt-dlp: {original[:220]}") from fallback_error


def extract_media_info(url: str) -> dict[str, Any]:
    """Extract media and retry X syndication when yt-dlp returns incomplete metadata.

    Important: yt-dlp may return HTTP-successful tweet metadata with no usable
    formats. In that case extract_info() does not raise, so its exception
    fallback is never reached. The main Media tab must still try syndication.
    """
    info = extract_info(url)
    info = enrich_twitter_info(info, url)
    if is_tiktok_url(url) and classify_media(info, url) == "unknown":
        try:
            info = musicaldown_info(url)
        except Exception:
            pass
    if twitter_status_id(url):
        # If yt-dlp omitted the media type/formats, ask the public syndication
        # endpoint explicitly. Do not replace a valid detected video with a GIF.
        if classify_media(info, url) == "unknown":
            fallback = twitter_syndication_info(url)
            if fallback:
                info = enrich_twitter_info(fallback, url)
        # Re-check after enrichment; this also catches animated_gif metadata
        # attached to an otherwise ordinary MP4 transport stream.
    return info


class MetaParser(__import__("html.parser").parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.meta: dict[str, str] = {}
        self.title_parts: list[str] = []
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() == "meta":
            key = (attrs.get("property") or attrs.get("name") or "").lower()
            value = attrs.get("content")
            if key and value:
                self.meta[key] = html.unescape(value.strip())
        elif tag.lower() == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and data.strip():
            self.title_parts.append(data.strip())


def fetch_public_page(url: str) -> tuple[str, str, dict[str, str]]:
    # Fetch only public HTTP(S) pages; revalidate redirects to avoid local-network access.
    current = validate_url(url)
    for _ in range(5):
        req = urllib.request.Request(current, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/125 Safari/537.36", "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
        try:
            with safe_urlopen(req, timeout=20) as response:
                final_url = validate_url(response.geturl())
                content_type = response.headers.get_content_type()
                if content_type.startswith(("video/", "image/", "audio/")):
                    return final_url, content_type, {}
                raw = response.read(3_000_000)
                charset = response.headers.get_content_charset() or "utf-8"
                page = raw.decode(charset, errors="replace")
                parser = MetaParser(); parser.feed(page)
                meta = parser.meta
                if parser.title_parts:
                    meta.setdefault("title", " ".join(parser.title_parts))
                # Some profile pages (notably X/Twitter) expose the banner URL
                # inside their public page JSON rather than an HTML meta tag.
                if not any(k in meta for k in ("profile_banner_url", "profile_banner_url_https", "twitter:profile_banner")):
                    match = re.search(r'"(?:profile_banner_url_https|profile_banner_url|profile_banner)"\s*:\s*"((?:\\.|[^"\\])*)"', page)
                    if match:
                        banner = match.group(1).replace(r"\/", "/").replace(r"\u0026", "&").replace(r"\u003F", "?")
                        meta["profile_banner_url"] = banner
                # Public YouTube channel JSON can expose banner variants separately from thumbnails.
                if "youtube:channel_banner" not in meta:
                    ymatch = re.search(r'"(?:bannerExternalUrl|channelBanner|tvBanner)"\s*:\s*"(https?://[^"\\]+)', page)
                    if ymatch:
                        meta["youtube:channel_banner"] = ymatch.group(1).replace(r"\u0026", "&")
                    else:
                        # Channel pages commonly embed banner variants as
                        # {"banner":{"thumbnails":[{"url":...,"width":...}]}}.
                        bmatch = re.search(r'"banner"\s*:\s*\{.{0,12000}?"url"\s*:\s*"(https?://[^"\\]+)', page, re.S)
                        if bmatch:
                            meta["youtube:channel_banner"] = bmatch.group(1).replace(r"\u0026", "&")
                return final_url, content_type, meta
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Сайт вернул HTTP {exc.code}. Возможно, нужна авторизация или ссылка недоступна.") from exc
        except Exception as exc:
            raise RuntimeError(f"Не удалось открыть публичную страницу: {str(exc)[:250]}") from exc
    raise RuntimeError("Слишком много перенаправлений.")


def metadata_fallback(url: str) -> dict[str, Any]:
    final_url, content_type, meta = fetch_public_page(url)
    if content_type.startswith(("video/", "image/", "audio/")):
        media_url = final_url
        title = Path(urlparse(final_url).path).name or "Медиафайл"
        mime = content_type
    else:
        video = meta.get("og:video:secure_url") or meta.get("og:video") or meta.get("twitter:player:stream")
        image = meta.get("og:image:secure_url") or meta.get("og:image") or meta.get("twitter:image")
        media_url = video or image
        if not media_url:
            raise RuntimeError("Страница открылась, но не содержит общедоступную ссылку на изображение или видео. Для приватных публикаций может потребоваться вход в аккаунт.")
        media_url = urljoin(final_url, media_url)
        title = meta.get("og:title") or meta.get("twitter:title") or meta.get("title") or "Медиа из публикации"
        mime = "video/unknown" if video else "image/unknown"
    media_url = validate_url(media_url)
    is_video = mime.startswith("video/")
    path_ext = Path(urlparse(media_url).path).suffix.lower()
    ext = mimetypes.guess_extension(mime.split(";")[0]) or (path_ext if path_ext in {".gif", ".png", ".jpg", ".jpeg", ".webp", ".mp4", ".webm", ".mp3", ".m4a"} else (".mp4" if is_video else ".jpg"))
    return {"title": title, "uploader": "", "duration": None, "description": meta.get("og:description") or meta.get("description") or "", "thumbnail": meta.get("og:image") or (media_url if not is_video else None), "webpage_url": final_url, "extractor_key": "Public metadata", "formats": [{"format_id": "direct", "label": "Исходный файл", "height": None, "kind": "video" if is_video else "image", "filesize": None}], "_reimu_direct_url": media_url, "_reimu_ext": ext, "_reimu_kind": "video" if is_video else ("gif" if ext.lower() == ".gif" else "image")}


@app.on_event("startup")
def startup_cleanup() -> None:
    # Render Free has an ephemeral filesystem. Remove leftovers if the process
    # restarts without a clean shutdown; no visitor data is meant to persist.
    import shutil
    for child in DOWNLOAD_DIR.iterdir():
        if child.is_dir():
            shutil.rmtree(child, ignore_errors=True)
        elif child.is_file():
            child.unlink(missing_ok=True)


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        return HTMLResponse("<h1>REIMU</h1><p>Не найден static/index.html</p>", status_code=500)
    return HTMLResponse(index_file.read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "ok": True,
        "service": "REIMU Media Downloader",
        "yt_dlp": getattr(yt_dlp.version, "__version__", "unknown"),
        "ffmpeg_isolation": "local-file-only; network protocols disabled for GIF conversion",
    }


@app.post("/api/analyze")
def analyze(request: AnalyzeRequest) -> dict[str, Any]:
    url = validate_submitted_url(request.url)
    if is_spotify(url):
        raise HTTPException(422, "Spotify предоставляет ссылку и метаданные, но не разрешает скачивание защищённого аудио.")
    info = extract_media_info(url)
    kind = classify_media(info, url)
    if is_music_service(url):
        audio_formats = [f for f in (info.get("formats") or []) if isinstance(f, dict) and f.get("acodec") not in (None, "none")]
        if not audio_formats and info.get("acodec") in (None, "none"):
            raise HTTPException(422, "Для этой музыкальной ссылки не найден доступный аудиопоток. Видео-загрузка для музыкальных сервисов отключена.")
        kind = "audio"
    if kind == "unknown":
        raise HTTPException(422, "Не удалось определить тип содержимого по открытым данным источника. Попробуй прямую ссылку на файл.")
    thumbnails = info.get("thumbnails") or []
    thumbnail = info.get("thumbnail")
    if not thumbnail and thumbnails:
        for item in reversed(thumbnails):
            if isinstance(item, dict) and item.get("url"):
                thumbnail = item["url"]
                break
    duration = safe_int(info.get("duration"))
    # A browser-playable progressive MP4 is used for an inline preview when
    # the extractor exposes one. Never use a video-only DASH/HLS fragment.
    preview_url = None
    if kind == "video":
        preview_candidates = []
        for fmt in (info.get("formats") or []):
            if not isinstance(fmt, dict):
                continue
            candidate_url = fmt.get("url")
            protocol = str(fmt.get("protocol") or "")
            ext = str(fmt.get("ext") or "").lower()
            codec_known_video = fmt.get("vcodec") not in (None, "none")
            # X's generic progressive MP4 format may omit vcodec in metadata,
            # even though the downloaded file is a valid H.264 video.
            x_mp4_without_codec = bool(twitter_status_id(url)) and ext == "mp4"
            if (isinstance(candidate_url, str) and candidate_url.startswith(("https://", "http://"))
                    and ext == "mp4" and (codec_known_video or x_mp4_without_codec)
                    and protocol in {"https", "http"}):
                preview_candidates.append(fmt)
        if preview_candidates:
            # Prefer a modest preview stream to avoid downloading the full
            # source resolution just to play the inline preview.
            under_720 = [f for f in preview_candidates if (safe_int(f.get("height")) or 0) <= 720]
            pool = under_720 or preview_candidates
            pool.sort(key=lambda f: (safe_int(f.get("height")) or 0, safe_int(f.get("tbr")) or 0))
            preview_url = pool[-1].get("url") if under_720 else pool[0].get("url")
    # Format selection is automatic: video uses the best available stream,
    # audio is converted to MP3, and still media is downloaded as-is.
    formats: list[dict[str, Any]] = []
    return {
        "title": info.get("title") or "Без названия",
        "uploader": info.get("uploader") or info.get("channel") or "",
        "duration": duration,
        "description": (info.get("description") or "")[:4000],
        "thumbnail": thumbnail,
        "preview_url": preview_url,
        "webpage_url": info.get("webpage_url") or url,
        "extractor": info.get("extractor_key") or info.get("extractor") or "Источник",
        "formats": formats,
        "is_playlist": info.get("_type") == "playlist",
        "media_kind": kind,
    }


@app.post("/api/assets/analyze")
def analyze_asset(request: AssetAnalyzeRequest) -> dict[str, Any]:
    raw_asset = request.url.strip()
    if "://" in raw_asset or re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}.*", raw_asset):
        validate_submitted_url(raw_asset if "://" in raw_asset else "https://" + raw_asset)
    elif not (request.asset_type in {"emoji", "sticker"} and re.fullmatch(r"\d{15,22}", raw_asset)):
        raise HTTPException(400, "Укажи ссылку на поддерживаемую платформу или допустимый Discord ID.")
    result = resolve_asset(request.url, request.asset_type)
    return result


def queue_direct_job(url: str, background: BackgroundTasks, kind: str) -> dict[str, str]:
    job_id = uuid.uuid4().hex
    reserve_job(job_id, url, kind, False)
    background.add_task(download_worker, job_id, url, kind, False)
    return {"job_id":job_id, "status":"queued"}


@app.post("/api/assets/download")
def download_asset(request: DownloadRequest, background: BackgroundTasks) -> dict[str, str]:
    return queue_direct_job(validate_submitted_url(request.url), background, "asset")


@app.post("/api/thumbnail")
def download_thumbnail(request: ThumbnailRequest, background: BackgroundTasks) -> dict[str, str]:
    url = validate_submitted_url(request.url)
    return queue_direct_job(url, background, "thumbnail")

def validate_format_selector(value: str) -> str:
    value = (value or "best").strip()
    if value in {"best", "direct"} or re.fullmatch(r"[A-Za-z0-9_-]{1,40}", value):
        return value
    # Only accept the resolution selectors generated by compact_formats().
    pattern = r"best\[height<=\d+\]/bestvideo\*\[height<=\d+\]\+bestaudio/best\[height<=\d+\]"
    if re.fullmatch(pattern, value):
        return value
    raise HTTPException(400, "Неизвестный формат. Повтори анализ ссылки и выбери качество заново.")


def update_progress(job_id: str, data: dict[str, Any]) -> None:
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return
        status = data.get("status") or "downloading"
        job["status"] = "processing" if status == "finished" else status
        total = data.get("total_bytes") or data.get("total_bytes_estimate") or 0
        downloaded = data.get("downloaded_bytes") or 0
        job["progress"] = round(downloaded * 100 / total, 1) if total else None
        job["speed"] = data.get("_speed_str") or data.get("speed")
        job["eta"] = data.get("_eta_str") or data.get("eta")


def download_worker(job_id: str, url: str, format_id: str, audio_only: bool) -> None:
    job_folder = DOWNLOAD_DIR / job_id
    job_folder.mkdir(parents=True, exist_ok=True)
    options = ydl_options()
    options.update({
        "outtmpl": str(job_folder / "%(title).140B-%(id)s.%(ext)s"),
        "progress_hooks": [lambda data: update_progress(job_id, data)],
        "overwrites": True,
        "continuedl": True,
    })

    try:
        if format_id in {"asset", "thumbnail"}:
            source_url = url
            title = "reimu_asset"
            if format_id == "thumbnail":
                info = extract_media_info(url)
                title = str(info.get("title") or "youtube_video")
                candidates = []
                if info.get("thumbnail"):
                    candidates.append((0, 0, str(info["thumbnail"])))
                for item in info.get("thumbnails") or []:
                    if isinstance(item, dict) and item.get("url"):
                        candidates.append((safe_int(item.get("width")) or 0, safe_int(item.get("height")) or 0, str(item["url"])))
                if not candidates:
                    raise RuntimeError("Источник не предоставил публичное превью для скачивания.")
                source_url = max(candidates, key=lambda x: x[0] * x[1])[2]
            source_url = validate_url(source_url)
            req = urllib.request.Request(source_url, headers={"User-Agent": "Mozilla/5.0", "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8"})
            with safe_urlopen(req, timeout=45) as response:
                validate_url(response.geturl())
                mime = response.headers.get_content_type().lower()
                if not mime.startswith("image/"):
                    raise RuntimeError("Ссылка источника не вернула изображение.")
                ext = mimetypes.guess_extension(mime) or Path(urlparse(response.geturl()).path).suffix.lower() or ".jpg"
                if ext == ".jpe": ext = ".jpg"
                safe_title = re.sub(r"[^A-Za-z0-9._-]+", "_", title)[:75].strip("._") or "reimu_image"
                suffix = "-thumbnail" if format_id == "thumbnail" else ""
                target = job_folder / f"{safe_title}{suffix}{ext}"
                total = safe_int(response.headers.get("Content-Length")) or 0
                downloaded = 0
                with target.open("wb") as output:
                    while True:
                        chunk = response.read(256 * 1024)
                        if not chunk: break
                        downloaded += len(chunk)
                        if downloaded > MAX_DOWNLOAD_BYTES:
                            raise RuntimeError("Превышен лимит размера файла 200 МБ.")
                        output.write(chunk)
                        update_progress(job_id, {"status":"downloading", "downloaded_bytes":downloaded, "total_bytes":total})
                if not target.exists() or target.stat().st_size == 0:
                    raise RuntimeError("Источник вернул пустой файл изображения.")
        elif format_id == "gif":
            info = extract_media_info(url)
            if is_twitter_animated_gif(info, url):
                # X stores animated GIF posts as MP4. Prefer its public
                # syndication CDN variants; yt-dlp's GIF pseudo-format is not
                # consistently exposed across versions.
                sources = []
                variants = [v for v in info.get("_reimu_twitter_variants", []) if isinstance(v, dict) and v.get("url")]
                if not variants:
                    variants = twitter_syndication_metadata(url).get("variants") or []
                if variants:
                    mp4_variants = [v for v in variants if "mp4" in str(v.get("content_type") or "").lower()]
                    candidates = mp4_variants or variants
                    selected_variant = max(candidates, key=lambda v: safe_int(v.get("bitrate")) or 0)
                    direct_video_url = validate_url(str(selected_variant.get("url") or ""))
                    source = job_folder / "x_twitter_animation.mp4"
                    request = urllib.request.Request(direct_video_url, headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*"})
                    with safe_urlopen(request, timeout=45) as response:
                        validate_url(response.geturl())
                        total = safe_int(response.headers.get("Content-Length")) or 0
                        downloaded = 0
                        with source.open("wb") as output:
                            while True:
                                chunk = response.read(256 * 1024)
                                if not chunk:
                                    break
                                downloaded += len(chunk)
                                if downloaded > MAX_DOWNLOAD_BYTES:
                                    raise RuntimeError("Превышен лимит размера файла 200 МБ.")
                                output.write(chunk)
                                update_progress(job_id, {"status": "downloading", "downloaded_bytes": downloaded, "total_bytes": total})
                    if source.exists() and source.stat().st_size:
                        sources = [source]
                if not sources:
                    gif_formats = [f for f in (info.get("formats") or []) if isinstance(f, dict)
                                   and f.get("vcodec") not in (None, "none") and f.get("url")]
                    if not gif_formats:
                        raise RuntimeError("X распознал анимированный GIF, но не предоставил доступный видеопоток. Проверь, что публикация открыта.")
                    selected = max(gif_formats, key=lambda f: safe_int(f.get("height")) or 0)
                    options["format"] = str(selected.get("format_id"))
                    with yt_dlp.YoutubeDL(options) as ydl:
                        ydl.download([url])
                    sources = [p for p in job_folder.iterdir() if p.is_file() and p.suffix.lower() in {".mp4", ".m4v", ".webm", ".mov"}]
                if not sources:
                    raise RuntimeError("Не найден исходный видеопоток анимированного GIF.")
                source = max(sources, key=lambda p: p.stat().st_size)
                target = source.with_suffix(".gif")
                # FFmpeg only receives a downloaded local file, never the
                # user-provided URL. Force a known media demuxer and disable
                # network/pipe protocols to prevent playlist/protocol chaining.
                if source.stat().st_size > 200 * 1024 * 1024:
                    raise RuntimeError("Файл слишком большой для безопасного преобразования GIF (лимит 200 МБ).")
                demuxer = "matroska,webm" if source.suffix.lower() == ".webm" else "mov,mp4,m4a,3gp,3g2,mj2"
                command = ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error",
                           "-protocol_whitelist", "file", "-max_alloc", "268435456",
                           "-threads", "1", "-t", "30", "-f", demuxer, "-i", str(source),
                           "-filter_complex",
                           "[0:v]fps=15,scale=720:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse=dither=bayer",
                           "-loop", "0", str(target)]
                proc = subprocess.run(command, capture_output=True, text=True, timeout=120,
                                      shell=False, close_fds=True)
                if proc.returncode != 0 or not target.exists() or target.stat().st_size == 0:
                    raise RuntimeError("Не удалось преобразовать GIF из X: " + (proc.stderr[-500:] if proc.stderr else "FFmpeg завершился с ошибкой"))
                source.unlink(missing_ok=True)
            else:
                # Native GIF formats are downloaded unchanged.
                options["format"] = "best[ext=gif]/best"
                with yt_dlp.YoutubeDL(options) as ydl:
                    ydl.download([url])
        elif format_id in {"direct", "image"}:
            # First resolve with yt-dlp. metadata_fallback is only used for plain public file URLs.
            try:
                info = extract_info(url)
            except Exception:
                info = metadata_fallback(url)
            direct_url = info.get("_reimu_direct_url")
            if direct_url:
                ext = str(info.get("_reimu_ext") or ".bin").lower()
                if format_id == "image" and ext in {".mp4", ".webm", ".mov"}:
                    raise RuntimeError("Источник вернул видео вместо изображения.")
                name = re.sub(r"[^A-Za-z0-9._-]+", "_", info.get("title", "reimu_media"))[:90].strip("._") or "reimu_media"
                target = job_folder / f"{name}{ext}"
                req = urllib.request.Request(direct_url, headers={"User-Agent": "Mozilla/5.0"})
                with safe_urlopen(req, timeout=30) as response, target.open("wb") as output:
                    total = safe_int(response.headers.get("Content-Length")) or 0
                    downloaded = 0
                    while True:
                        chunk = response.read(256 * 1024)
                        if not chunk: break
                        downloaded += len(chunk)
                        if downloaded > MAX_DOWNLOAD_BYTES:
                            raise RuntimeError("Превышен лимит размера файла 200 МБ.")
                        output.write(chunk)
                        update_progress(job_id, {"status": "downloading", "downloaded_bytes": downloaded, "total_bytes": total})
                    update_progress(job_id, {"status": "finished"})
            else:
                options["format"] = "best"
                with yt_dlp.YoutubeDL(options) as ydl:
                    ydl.download([url])
        else:
            if is_tiktok_url(url) and not audio_only:
                try:
                    musicaldown_download(url, job_folder, job_id)
                except Exception as musical_error:
                    # Keep yt-dlp as a fallback so TikTok downloads do not become
                    # dependent on MusicalDown availability or its changing form flow.
                    try:
                        options["format"] = "best[ext=mp4]/bestvideo*+bestaudio/best"
                        options["merge_output_format"] = "mp4"
                        with yt_dlp.YoutubeDL(options) as ydl:
                            ydl.download([url])
                    except Exception as fallback_error:
                        raise RuntimeError(
                            "Не удалось скачать TikTok ни через MusicalDown HD, ни через yt-dlp. "
                            f"MusicalDown: {str(musical_error)[:260]}; yt-dlp: {str(fallback_error)[:260]}"
                        ) from fallback_error
            elif audio_only:
                options["format"] = "bestaudio/best"
                options["postprocessors"] = [{"key": "FFmpegExtractAudio", "preferredcodec": "mp3", "preferredquality": "192"}]
            else:
                # X GIF posts are already MP4 streams. Select the exposed
                # progressive MP4 format directly (often named "http") and
                # preserve it instead of converting it to GIF or remuxing it.
                info = extract_media_info(url) if twitter_status_id(url) else {}
                x_mp4 = []
                if twitter_status_id(url):
                    x_mp4 = [f for f in (info.get("formats") or [])
                             if isinstance(f, dict) and f.get("url")
                             and str(f.get("ext") or "").lower() == "mp4"]
                if x_mp4:
                    selected = max(x_mp4, key=lambda f: (safe_int(f.get("height")) or 0, safe_int(f.get("tbr")) or 0))
                    options["format"] = str(selected.get("format_id") or "best")
                    options.pop("merge_output_format", None)
                    options.pop("postprocessors", None)
                else:
                    # Prefer MP4-compatible streams and remux the final video to MP4.
                    options["format"] = "best[ext=mp4]/bestvideo*[ext=mp4]+bestaudio[ext=m4a]/bestvideo*+bestaudio/best"
                    options["merge_output_format"] = "mp4"
                    options["postprocessors"] = [{"key": "FFmpegVideoRemuxer", "preferedformat": "mp4"}]
            if not (is_tiktok_url(url) and not audio_only):
                with yt_dlp.YoutubeDL(options) as ydl:
                    ydl.download([url])
        files = [p for p in job_folder.iterdir() if p.is_file() and not p.name.endswith((".part", ".ytdl"))]
        if not files:
            raise RuntimeError("Загрузка завершилась, но итоговый файл не найден.")
        result = max(files, key=lambda p: p.stat().st_size)
        if result.stat().st_size > MAX_DOWNLOAD_BYTES:
            raise RuntimeError("Превышен лимит размера файла 200 МБ.")
        with JOBS_LOCK:
            if job_id in JOBS:
                JOBS[job_id].update({
                    "status": "finished",
                    "progress": 100,
                    "filename": result.name,
                    "path": str(result),
                })
    except Exception as exc:
        import shutil
        shutil.rmtree(job_folder, ignore_errors=True)
        with JOBS_LOCK:
            if job_id in JOBS:
                JOBS[job_id].update({"status": "error", "error": (str(exc).strip() or exc.__class__.__name__)[:300]})


@app.post("/api/download")
def start_download(request: DownloadRequest, background: BackgroundTasks) -> dict[str, str]:
    url = validate_submitted_url(request.url)
    if is_spotify(url):
        raise HTTPException(422, "Spotify не предоставляет скачивание защищённого аудио.")
    # Music platforms are audio-only. For other sources, verify the actual media kind
    # before queuing a video/audio task, preventing mismatched UI actions.
    if is_music_service(url):
        request.audio_only = True
        request.format_id = "best"
    if not is_music_service(url):
        try:
            info = extract_media_info(url)
            kind = classify_media(info, url)
        except HTTPException:
            raise
        if kind in {"image", "gif"} and request.audio_only:
            raise HTTPException(422, "Это изображение/GIF, аудиодорожки у него нет.")
        if kind == "audio" and not request.audio_only:
            raise HTTPException(422, "Это аудиоматериал, видеодорожки нет. Выбери MP3.")
        if kind not in {"video", "audio", "image", "gif"}:
            raise HTTPException(422, "Тип содержимого не удалось подтвердить.")
        if kind == "gif":
            request.format_id = "gif"
        elif kind == "image":
            request.format_id = "image"
        elif kind == "video":
            request.format_id = "best"
    format_id = validate_format_selector(request.format_id)
    job_id = uuid.uuid4().hex
    reserve_job(job_id, url, format_id, request.audio_only)
    background.add_task(download_worker, job_id, url, format_id, request.audio_only)
    return {"job_id": job_id, "status": "queued"}


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str) -> dict[str, Any]:
    if not re.fullmatch(r"[a-f0-9]{32}", job_id):
        raise HTTPException(404, "Задача не найдена.")
    cleanup_expired_jobs()
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            raise HTTPException(404, "Задача не найдена. Возможно, сервер перезапускался.")
        data = {key: value for key, value in job.items() if key != "path"}
    if data.get("status") == "finished":
        data["download_url"] = f"/api/files/{job_id}"
    return data


@app.get("/api/files/{job_id}")
def get_file(job_id: str) -> FileResponse:
    if not re.fullmatch(r"[a-f0-9]{32}", job_id):
        raise HTTPException(404, "Файл не найден.")
    cleanup_expired_jobs()
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        path = job.get("path") if job and job.get("status") == "finished" else None
    if not path or not Path(path).is_file():
        raise HTTPException(404, "Файл ещё не готов или уже недоступен.")
    file_path = Path(path)
    return FileResponse(file_path, filename=file_path.name, media_type="application/octet-stream")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=int(__import__("os").environ.get("PORT", "8000")), reload=False)
