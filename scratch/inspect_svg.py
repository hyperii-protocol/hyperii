import xml.etree.ElementTree as ET
import re
import base64
from io import BytesIO
from PIL import Image

def analyze_svg():
    with open('docs/hyperii_arch_digrm.svg', 'r', encoding='utf-8', errors='ignore') as f:
        raw = f.read()

    print("SVG Raw Length:", len(raw))

    # Parse XML
    tree = ET.parse('docs/hyperii_arch_digrm.svg')
    root = tree.getroot()
    print("viewBox:", root.attrib.get('viewBox'))
    print("width:", root.attrib.get('width'))
    print("height:", root.attrib.get('height'))

    # Extract all text elements
    texts = []
    for elem in root.iter():
        if elem.text and elem.text.strip():
            texts.append((elem.tag.split('}')[-1], elem.text.strip()))
    print(f"Direct text tags count: {len(texts)}")
    for tag, t in texts:
        print(f"  [{tag}] {t}")

    # Inspect images
    images = []
    for elem in root.iter():
        tag = elem.tag.split('}')[-1]
        if tag == 'image':
            href = elem.attrib.get('{http://www.w3.org/1999/xlink}href') or elem.attrib.get('href') or ''
            w = elem.attrib.get('width')
            h = elem.attrib.get('height')
            images.append((w, h, href))

    print(f"\nTotal image elements: {len(images)}")
    
    # Check dimensions of images
    small_text_images = 0
    large_images = 0
    for w, h, href in images:
        if w and h:
            wf, hf = float(w), float(h)
            if hf < 50:
                small_text_images += 1
            else:
                large_images += 1
    print(f"Small images (likely labels/badges, h < 50): {small_text_images}")
    print(f"Large images (cards/nodes, h >= 50): {large_images}")

    # Inspect layout structure: group tags and transforms
    groups = []
    for elem in root.findall('.//{http://www.w3.org/2000/svg}g'):
        transform = elem.attrib.get('transform')
        if transform:
            groups.append(transform)
    print(f"\nTotal groups with transform: {len(groups)}")

if __name__ == '__main__':
    analyze_svg()
