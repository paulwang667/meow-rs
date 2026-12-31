"""Build the same opt-in portal as the controller without replacing /portal."""
from pathlib import Path
import shutil
import sys

here = Path(__file__).resolve().parent
static = here.parents[2] / "crates/meow-controller/static"
output = Path(sys.argv[1])
output.mkdir(mode=0o700, exist_ok=True)
html = (static / "portal.html").read_text()
for marker, ext in [("<!-- collab-directory -->", "html"), ("/* collab-directory */", "js")]:
    if html.count(marker) != 1:
        raise ValueError(f"unexpected portal marker {marker}")
    html = html.replace(marker, (static / f"collab-directory.{ext}").read_text())
(output / "portal.html").write_text(html)
for item in ["locations.conf", "meow-collab-directory.service"]:
    shutil.copyfile(here / item, output / item)
shutil.copyfile(sys.argv[2], output / "directory")
