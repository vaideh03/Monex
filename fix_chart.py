import os, re
template_dir = r"c:\Users\chirag\OneDrive\Desktop\sample\Project\templates"
for file in ["index.html", "analytics.html", "incident.html"]:
    path = os.path.join(template_dir, file)
    with open(path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    new_content = re.sub(r'borderWidth:\s*\d+,\s*borderColor:\s*[\'\"`]var\(--surface-flat\)[\'\"`]', 'borderWidth: 0', content)
    
    if new_content != content:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(new_content)
        print(f"Fixed {file}")
