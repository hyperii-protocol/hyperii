import xml.etree.ElementTree as ET
import re

tree = ET.parse('docs/hyperii_arch_digrm.svg')
root = tree.getroot()

# Traverse the tree while tracking matrix/transform hierarchies
def parse_transform(t_str):
    if not t_str:
        return 1.0, 0.0, 0.0, 1.0, 0.0, 0.0 # a, b, c, d, e, f (identity)
    m = re.search(r'matrix\(([-0-9.eE]+)[, ]+([-0-9.eE]+)[, ]+([-0-9.eE]+)[, ]+([-0-9.eE]+)[, ]+([-0-9.eE]+)[, ]+([-0-9.eE]+)\)', t_str)
    if m:
        return [float(x) for x in m.groups()]
    m = re.search(r'translate\(([-0-9.eE]+)[, ]+([-0-9.eE]+)\)', t_str)
    if m:
        return 1.0, 0.0, 0.0, 1.0, float(m.group(1)), float(m.group(2))
    return 1.0, 0.0, 0.0, 1.0, 0.0, 0.0

def multiply_matrix(m1, m2):
    # m = [a, b, c, d, e, f]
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

visual_nodes = []

def walk(elem, parent_matrix, in_defs=False):
    tag = elem.tag.split('}')[-1]
    if tag in ['defs', 'mask', 'clipPath']:
        in_defs = True
        
    t_str = elem.attrib.get('transform', '')
    local_m = parse_transform(t_str)
    curr_m = multiply_matrix(parent_matrix, local_m)
    
    if not in_defs:
        if tag in ['rect', 'image', 'path', 'g', 'text']:
            x = float(elem.attrib.get('x', 0))
            y = float(elem.attrib.get('y', 0))
            w = float(elem.attrib.get('width', 0))
            h = float(elem.attrib.get('height', 0))
            # Apply transform to (x, y)
            gx = curr_m[0]*x + curr_m[2]*y + curr_m[4]
            gy = curr_m[1]*x + curr_m[3]*y + curr_m[5]
            gw = w * abs(curr_m[0]) if curr_m[0] != 0 else w
            gh = h * abs(curr_m[3]) if curr_m[3] != 0 else h
            
            href = elem.attrib.get('{http://www.w3.org/1999/xlink}href') or elem.attrib.get('href') or ''
            visual_nodes.append({
                'tag': tag,
                'x': gx,
                'y': gy,
                'w': gw,
                'h': gh,
                'has_image': len(href) > 0,
                'id': elem.attrib.get('id', '')
            })
            
    for child in elem:
        walk(child, curr_m, in_defs)

walk(root, (1.0, 0.0, 0.0, 1.0, 0.0, 0.0))

print(f"Visual elements found outside defs: {len(visual_nodes)}")

# Let's see the coordinate bounding box of actual visual elements
real_xs = [v['x'] for v in visual_nodes if v['w'] > 0]
real_ys = [v['y'] for v in visual_nodes if v['h'] > 0]
print(f"Actual diagram canvas: X from {min(real_xs):.1f} to {max(real_xs):.1f} (span: {max(real_xs)-min(real_xs):.1f})")
print(f"Actual diagram canvas: Y from {min(real_ys):.1f} to {max(real_ys):.1f} (span: {max(real_ys)-min(real_ys):.1f})")

# Let's inspect the images: how many node cards exist?
node_images = [v for v in visual_nodes if v['tag'] == 'image' and v['w'] > 50 and v['h'] > 30]
print(f"Node / Card images: {len(node_images)}")
# Sort them by X and Y
node_images.sort(key=lambda n: (n['x'], n['y']))
print("\nFirst 15 node card coordinates (x, y, w, h):")
for n in node_images[:15]:
    print(f"  Node at x={n['x']:.1f}, y={n['y']:.1f}, w={n['w']:.1f}, h={n['h']:.1f}")
