#!/data/data/com.termux/files/usr/bin/bash
set -e
cd "$(dirname "$0")"
if ! command -v ffmpeg >/dev/null 2>&1; then echo "FFmpeg не найден. Установи: pkg install ffmpeg"; exit 1; fi
if ! command -v deno >/dev/null 2>&1; then echo "Deno не найден. Установи: pkg install deno"; exit 1; fi
python -m uvicorn app:app --host 127.0.0.1 --port 8000
