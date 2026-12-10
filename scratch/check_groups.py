import xml.etree.ElementTree as ET
import re

tree = ET.parse('docs/hyperii_arch_digrm.svg')
root = tree.getroot()

# Search for group texts or titles
for elem in root.iter():
    tag = elem.tag.split('}')[-1]
    text = ''.join(elem.itertext()).strip()
    if 'Group' in text or 'group' in text or 'Crypto' in text or 'Mesh' in text or 'Certifier' in text:
        print(f"Tag: {tag}, text: {text[:80]}, attrib: {elem.attrib}")

# Search for all image hrefs or text associated with groups
images = []
for elem in root.iter():
    tag = elem.tag.split('}')[-1]
    if tag == 'image':
        w = float(elem.attrib.get('width', 0))
        h = float(elem.attrib.get('height', 0))
        images.append((w, h))

print(f"Total images: {len(images)}")
