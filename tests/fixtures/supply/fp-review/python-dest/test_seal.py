def open_as_owner(dest: Path | None = None) -> Path:
    dest = dest or Path("opened")
    return dest
