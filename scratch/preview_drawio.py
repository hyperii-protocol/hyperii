import xml.etree.ElementTree as ET
import re
import html
from PIL import Image, ImageDraw, ImageFont

def parse_style(style_str):
    res = {}
    for part in style_str.split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            res[k.strip()] = v.strip()
    return res

def strip_html(val):
    val = html.unescape(val)
    val = re.sub(r'<div[^>]*>', '\n', val)
    val = re.sub(r'<[^>]+>', '', val)
    return val.strip()

def render_preview():
    tree = ET.parse('docs/hyperii_v3_architecture.drawio')
    root = tree.getroot()
    model = root.find('.//mxGraphModel')
    W = int(model.attrib['pageWidth'])
    H = int(model.attrib['pageHeight'])

    img = Image.new('RGB', (W, H), color=(248, 250, 252))
    draw = ImageDraw.Draw(img)

    try:
        font_bold = ImageFont.truetype("arialbd.ttf", 12)
        font_reg = ImageFont.truetype("arial.ttf", 10)
    except Exception:
        font_bold = ImageFont.load_default()
        font_reg = ImageFont.load_default()

    containers = {}
    nodes = {}

    cells = root.findall('.//mxCell')
    # Pass 1: containers and banners (parent="1")
    for c in cells:
        if c.attrib.get('vertex') == '1' and c.attrib.get('parent') == '1':
            geo = c.find('mxGeometry')
            x, y, w, h = float(geo.attrib['x']), float(geo.attrib['y']), float(geo.attrib['width']), float(geo.attrib['height'])
            st = parse_style(c.attrib.get('style', ''))
            fill = st.get('fillColor', '#FFFFFF')
            stroke = st.get('strokeColor', '#334155')
            body_fill = st.get('swimlaneFillColor', fill)
            cid = c.attrib['id']
            if 'swimlane' in c.attrib.get('style', ''):
                draw.rounded_rectangle([x, y, x+w, y+h], radius=6, fill=body_fill, outline=stroke, width=2)
                draw.rectangle([x, y, x+w, y+34], fill=fill, outline=stroke, width=2)
                draw.text((x+12, y+10), strip_html(c.attrib.get('value', '')), fill="#FFFFFF", font=font_bold)
                containers[cid] = (x, y, w, h)
            else:
                draw.rounded_rectangle([x, y, x+w, y+h], radius=6, fill=fill, outline=stroke, width=2)
                lines = [l.strip() for l in strip_html(c.attrib.get('value', '')).split('\n') if l.strip()]
                for li, line in enumerate(lines):
                    draw.text((x+20, y+12 + li*20), line, fill="#FFFFFF" if fill == "#0F172A" else "#0F172A", font=font_bold if li==0 else font_reg)
                nodes[cid] = (x, y, w, h)

    # Pass 2: child nodes
    for c in cells:
        if c.attrib.get('vertex') == '1' and c.attrib.get('parent') in containers:
            px, py, _, _ = containers[c.attrib['parent']]
            geo = c.find('mxGeometry')
            x = px + float(geo.attrib['x'])
            y = py + float(geo.attrib['y'])
            w, h = float(geo.attrib['width']), float(geo.attrib['height'])
            st = parse_style(c.attrib.get('style', ''))
            fill = st.get('fillColor', '#FFFFFF')
            stroke = st.get('strokeColor', '#64748B')
            draw.rounded_rectangle([x, y, x+w, y+h], radius=6, fill=fill, outline=stroke, width=2)
            lines = [l.strip() for l in strip_html(c.attrib.get('value', '')).split('\n') if l.strip()]
            for li, line in enumerate(lines[:3]):
                draw.text((x+8, y+6 + li*16), line[:45], fill="#0F172A" if li==0 else "#475569", font=font_bold if li==0 else font_reg)
            nodes[c.attrib['id']] = (x, y, w, h)

    # Pass 3: edges
    for c in cells:
        if c.attrib.get('edge') == '1':
            src = c.attrib.get('source')
            dst = c.attrib.get('target')
            if src in nodes and dst in nodes:
                sx, sy, sw, sh = nodes[src]
                dx, dy, dw, dh = nodes[dst]
                st = parse_style(c.attrib.get('style', ''))
                color = st.get('strokeColor', '#475569')
                ex = sx + sw * float(st.get('exitX', 0.5))
                ey = sy + sh * float(st.get('exitY', 0.5))
                nx = dx + dw * float(st.get('entryX', 0.5))
                ny = dy + dh * float(st.get('entryY', 0.5))
                pts = c.findall('.//mxPoint')
                if pts:
                    poly = [(ex, ey)] + [(float(p.attrib['x']), float(p.attrib['y'])) for p in pts] + [(nx, ny)]
                    for k in range(len(poly) - 1):
                        draw.line([poly[k][0], poly[k][1], poly[k+1][0], poly[k+1][1]], fill=color, width=2)
                elif abs(ey - ny) < 15:
                    draw.line([ex, ey, nx, ny], fill=color, width=2)
                else:
                    mid_y = (ey + ny) / 2
                    draw.line([ex, ey, ex, mid_y, nx, mid_y, nx, ny], fill=color, width=2)

    img.crop((0, 0, W, 1250)).save('scratch/drawio_preview_top.png')
    img.crop((0, 1180, W, H)).save('scratch/drawio_preview_bottom.png')
    print("Saved top & bottom Draw.io preview PNGs!")

if __name__ == '__main__':
    render_preview()
