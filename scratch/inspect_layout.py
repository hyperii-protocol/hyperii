import xml.etree.ElementTree as ET
import re

tree = ET.parse('docs/hyperii_arch_digrm.svg')
root = tree.getroot()

# Let's inspect paths, rects, and images and their bounding coordinates
elements = []

for elem in root.iter():
    tag = elem.tag.split('}')[-1]
    attrib = elem.attrib
    transform = attrib.get('transform', '')
    
    # Extract translate(x, y) if present
    tx, ty = 0.0, 0.0
    m = re.search(r'translate\(([-0-9.]+)[, ]+([-0-9.]+)\)', transform)
    if m:
        tx, ty = float(m.group(1)), float(m.group(2))
        
    x = float(attrib.get('x', 0)) if attrib.get('x') else tx
    y = float(attrib.get('y', 0)) if attrib.get('y') else ty
    w = float(attrib.get('width', 0)) if attrib.get('width') else 0
    h = float(attrib.get('height', 0)) if attrib.get('height') else 0
    
    if tag in ['rect', 'image']:
        elements.append((tag, x, y, w, h))

print(f"Total rect/image elements analyzed: {len(elements)}")

# Find bounding box of elements
xs = [e[1] for e in elements if e[3] > 0]
ys = [e[2] for e in elements if e[4] > 0]
if xs and ys:
    print(f"X bounds: min={min(xs):.1f}, max={max(xs):.1f}")
    print(f"Y bounds: min={min(ys):.1f}, max={max(ys):.1f}")

# Check horizontal clusters or vertical tiers
# Sort by X and Y to see the layout orientation
print("\nTop 20 largest rects (Group containers / major panels):")
rects = [e for e in elements if e[0] == 'rect' and e[3] > 200 and e[4] > 100]
rects.sort(key=lambda r: (r[1], r[2]))
for r in rects[:25]:
    print(f"  Rect at x={r[1]:.1f}, y={r[2]:.1f}, w={r[3]:.1f}, h={r[4]:.1f}")
