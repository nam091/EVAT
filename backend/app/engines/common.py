from __future__ import annotations


def strip_image_tag(image: str) -> str:
    if not image:
        return ""
    img = image.strip()
    if "@" in img:
        img = img.split("@", 1)[0]
    last_slash = img.rfind("/")
    last_colon = img.rfind(":")
    if last_colon > last_slash:
        img = img[:last_colon]
    return img.lower()
