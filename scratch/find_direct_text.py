import xml.etree.ElementTree as ET
import re

tree = ET.parse('docs/hyperii_arch_digrm.svg')
root = tree.getroot()

# Let's see the direct text elements in the entire SVG:
for elem in root.iter():
    if elem.text and elem.text.strip():
        tag = elem.tag.split('}')[-1]
        print(f"Tag: {tag}, text: '{elem.text.strip()}', attrib: {elem.attrib}")
