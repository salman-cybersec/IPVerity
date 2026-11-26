"""Generate the original IPVerity Windows icon using only Python's standard library."""
from __future__ import annotations
import math, struct, zlib
from pathlib import Path
SIZE = 256
def pixel(x: int, y: int) -> tuple[int, int, int, int]:
    edge=18; cx=min(max(x,edge),SIZE-edge-1); cy=min(max(y,edge),SIZE-edge-1)
    if (x-cx)**2+(y-cy)**2>edge**2: return (0,0,0,0)
    radius=math.hypot(x-128,y-128)
    color=(40,120,208,255) if radius<=94 else (16,24,39,255)
    if radius<=68: color=(16,24,39,255)
    for (x1,y1),(x2,y2) in [((82,130),(112,160)),((112,160),(178,91))]:
        dx,dy=x2-x1,y2-y1
        t=max(0.0,min(1.0,((x-x1)*dx+(y-y1)*dy)/(dx*dx+dy*dy)))
        if math.hypot(x-(x1+t*dx),y-(y1+t*dy))<=11: color=(112,199,255,255)
    return color
def png_bytes() -> bytes:
    rows=[]
    for y in range(SIZE):
        row=bytearray([0])
        for x in range(SIZE): row.extend(pixel(x,y))
        rows.append(bytes(row))
    def chunk(kind: bytes,data: bytes) -> bytes:
        return struct.pack(">I",len(data))+kind+data+struct.pack(">I",zlib.crc32(kind+data)&0xffffffff)
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">2I5B",SIZE,SIZE,8,6,0,0,0))+chunk(b"IDAT",zlib.compress(b"".join(rows),9))+chunk(b"IEND",b"")
def main() -> None:
    image=png_bytes()
    ico=struct.pack("<HHH",0,1,1)+struct.pack("<BBBBHHII",0,0,0,0,1,32,len(image),22)+image
    destination=Path(__file__).resolve().parents[1]/"packaging"/"ipverity.ico"
    destination.parent.mkdir(parents=True,exist_ok=True); destination.write_bytes(ico)
    print(f"Created {destination}")
if __name__=="__main__": main()
