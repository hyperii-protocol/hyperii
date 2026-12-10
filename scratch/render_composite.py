import xml.etree.ElementTree as ET
import re
import base64
from io import BytesIO
from PIL import Image, ImageDraw

def render_composite():
    tree = ET.parse('docs/hyperii_arch_digrm.svg')
    root = tree.getroot()

    def parse_transform(t_str):
        if not t_str:
            return 1.0, 0.0, 0.0, 1.0, 0.0, 0.0
        m = re.search(r'matrix\(([-0-9.eE]+)[, ]+([-0-9.eE]+)[, ]+([-0-9.eE]+)[, ]+([-0-9.eE]+)[, ]+([-0-9.eE]+)[, ]+([-0-9.eE]+)\)', t_str)
        if m:
            return [float(x) for x in m.groups()]
        m = re.search(r'translate\(([-0-9.eE]+)[, ]+([-0-9.eE]+)\)', t_str)
        if m:
            return 1.0, 0.0, 0.0, 1.0, float(m.group(1)), float(m.group(2))
        return 1.0, 0.0, 0.0, 1.0, 0.0, 0.0

    def multiply_matrix(m1, m2):
        a1, b1, c1, d1, e1, f1 = m1
        a2, b2, c2, d2, e2, f2 = m2
        return (
            a1*a2 + c1*b2,
            b1*a2 + d1*b2,
            a1*c2 + c1*d2,
            b1*c2 + d1*d2,
            a1*e2 + c1*f2 + e1,
            b1*e2 + d1*f2 + f1
        )

    items = []
    lines_and_paths = []

    def walk(elem, parent_matrix, in_defs=False):
        tag = elem.tag.split('}')[-1]
        if tag in ['defs', 'mask', 'clipPath']:
            in_defs = True

        t_str = elem.attrib.get('transform', '')
        local_m = parse_transform(t_str)
        curr_m = multiply_matrix(parent_matrix, local_m)

        if not in_defs:
            if tag == 'image':
                x = float(elem.attrib.get('x', 0))
                y = float(elem.attrib.get('y', 0))
                w = float(elem.attrib.get('width', 0))
                h = float(elem.attrib.get('height', 0))
                gx = curr_m[0]*x + curr_m[2]*y + curr_m[4]
                gy = curr_m[1]*x + curr_m[3]*y + curr_m[5]
                gw = w * abs(curr_m[0]) if curr_m[0] != 0 else w
                gh = h * abs(curr_m[3]) if curr_m[3] != 0 else h
                href = elem.attrib.get('{http://www.w3.org/1999/xlink}href') or elem.attrib.get('href') or ''
                if href.startswith('data:image/png;base64,'):
                    b64_data = href.split('data:image/png;base64,')[1]
                    raw_bytes = base64.b64decode(b64_data)
                    items.append((gx, gy, gw, gh, raw_bytes))
            elif tag == 'rect':
                # background rectangles for groups
                x = float(elem.attrib.get('x', 0))
                y = float(elem.attrib.get('y', 0))
                w = float(elem.attrib.get('width', 0))
                h = float(elem.attrib.get('height', 0))
                gx = curr_m[0]*x + curr_m[2]*y + curr_m[4]
                gy = curr_m[1]*x + curr_m[3]*y + curr_m[5]
                gw = w * abs(curr_m[0]) if curr_m[0] != 0 else w
                gh = h * abs(curr_m[3]) if curr_m[3] != 0 else h
                fill = elem.attrib.get('fill', '')
                stroke = elem.attrib.get('stroke', '')
                if w > 0 and h > 0 and x > -5000:
                    lines_and_paths.append(('rect', gx, gy, gw, gh, fill, stroke))

        for child in elem:
            walk(child, curr_m, in_defs)

    walk(root, (1.0, 0.0, 0.0, 1.0, 0.0, 0.0))
    print(f"Decoded {len(items)} base64 images and {len(lines_and_paths)} rects.")

    # Find total bounds
    all_x = [it[0] for it in items] + [r[1] for r in lines_and_paths]
    all_y = [it[1] for it in items] + [r[2] for r in lines_and_paths]
    min_x, max_x = min(all_x), max(all_x)
    min_y, max_y = min(all_y), max(all_y)
    print(f"Canvas bounds: X [{min_x:.1f}, {max_x:.1f}], Y [{min_y:.1f}, {max_y:.1f}]")

    # Let's save a set of regional panels so we can read them with read_file
    # Let's split into 4 horizontal sections:
    # Total width is ~12,000. Each section is ~3,000 pixels wide.
    total_w = max_x - min_x + 200
    total_h = max_y - min_y + 200

    num_panels = 5
    panel_w = total_w / num_panels

    for p in range(num_panels):
        px_start = min_x + p * panel_w - 50
        px_end = min_x + (p + 1) * panel_w + 50
        
        # Create an RGB image with dark slate background
        img_canvas = Image.new('RGB', (int(panel_w + 100), int(total_h)), color=(15, 23, 42)) # #0F172A
        draw = ImageDraw.Draw(img_canvas)

        # Draw rects
        for r in lines_and_paths:
            _, rx, ry, rw, rh, fill, stroke = r
            if rx + rw >= px_start and rx <= px_end:
                # convert to canvas coords
                cx = rx - px_start
                cy = ry - min_y + 100
                draw.rectangle([cx, cy, cx + rw, cy + rh], outline=(71, 85, 105), width=1)

        # Paste node images
        for it in items:
            ix, iy, iw, ih, img_bytes = it
            if ix + iw >= px_start and ix <= px_end:
                cx = int(ix - px_start)
                cy = int(iy - min_y + 100)
                try:
                    node_img = Image.open(BytesIO(img_bytes)).convert('RGBA')
                    if int(iw) > 0 and int(ih) > 0 and (int(iw) != node_img.width or int(ih) != node_img.height):
                        node_img = node_img.resize((int(iw), int(ih)), Image.Resampling.LANCZOS)
                    img_canvas.paste(node_img, (cx, cy), node_img)
                except Exception as e:
                    pass

        out_name = f'scratch/panel_{p+1}.png'
        # Scale to max width 2400 for reasonable file size
        scale = min(1.0, 2400.0 / img_canvas.width)
        if scale < 1.0:
            img_canvas = img_canvas.resize((int(img_canvas.width * scale), int(img_canvas.height * scale)), Image.Resampling.LANCZOS)
        img_canvas.save(out_name)
        print(f"Saved {out_name} (size: {img_canvas.size})")

if __name__ == '__main__':
    render_composite()
