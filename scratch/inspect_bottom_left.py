import xml.etree.ElementTree as ET
import re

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

images_info = []

def walk(elem, parent_matrix, in_defs=False):
    tag = elem.tag.split('}')[-1]
    if tag in ['defs', 'mask', 'clipPath']:
        in_defs = True

    t_str = elem.attrib.get('transform', '')
    local_m = parse_transform(t_str)
    curr_m = multiply_matrix(parent_matrix, local_m)

    if not in_defs and tag == 'image':
        x = float(elem.attrib.get('x', 0))
        y = float(elem.attrib.get('y', 0))
        w = float(elem.attrib.get('width', 0))
        h = float(elem.attrib.get('height', 0))
        gx = curr_m[0]*x + curr_m[2]*y + curr_m[4]
        gy = curr_m[1]*x + curr_m[3]*y + curr_m[5]
        images_info.append((gx, gy, w, h))

    for child in elem:
        walk(child, curr_m, in_defs)

walk(root, (1.0, 0.0, 0.0, 1.0, 0.0, 0.0))

print(f"Total image items: {len(images_info)}")
# Let's inspect images located at x < 200 and y > 1400:
bottom_left = [img for img in images_info if img[0] < 200 and img[1] > 1400]
print(f"Images at bottom left (x < 200, y > 1400): {len(bottom_left)}")
for img in bottom_left:
    print(f"  gx={img[0]:.1f}, gy={img[1]:.1f}, w={img[2]:.1f}, h={img[3]:.1f}")
