import os
import re

ALLOWED_EXTENSIONS = {'.csv', '.xlsx', '.xls'}

def scan_file_for_malware(filename: str, file_stream) -> dict:
    """
    Perform a heuristic check to validate file types and detect basic malicious patterns.
    """
    ext = os.path.splitext(filename)[1].lower()
    
    # 1. Extension validation
    if ext not in ALLOWED_EXTENSIONS:
        return {"safe": False, "reason": f"Disallowed file extension: {ext}"}
    
    # 2. Heuristic checks based on file type
    try:
        if ext == '.csv':
            # Scan for DDE Injection or macro payloads
            # Read first few KB to avoid massive memory usage if large
            content = file_stream.read(1024 * 50).decode('utf-8', errors='ignore')
            lines = content.split('\n')
            
            # Simple heuristic matching typical DDE payloads in spreadsheets
            dde_pattern = re.compile(r'^[=+\-@](.*?)(cmd|powershell|WScript|script|mshta|rundll32)', re.IGNORECASE)
            
            for line_idx, line in enumerate(lines):
                fields = line.split(',')
                for field in fields:
                    field = field.strip(' \'"')
                    # Check if cell starts with execution character and contains shell commands
                    if field and field[0] in ['=', '+', '-', '@']:
                        if dde_pattern.search(field):
                            return {"safe": False, "reason": f"DDE Injection payload detected in CSV on line {line_idx+1}"}
        
        elif ext in {'.xlsx', '.xls'}:
            # XLSX files are ZIP files. Check for PK header.
            # XLS files typically start with D0 CF 11 E0.
            magic = file_stream.read(4)
            if ext == '.xlsx' and magic[:2] != b'PK':
                return {"safe": False, "reason": "Spoofed .xlsx file (Invalid magic bytes/Not a ZIP archive)."}
            if ext == '.xls' and magic != b'\xd0\xcf\x11\xe0':
                return {"safe": False, "reason": "Spoofed .xls file (Invalid magic bytes)."}
            
    except Exception as e:
        return {"safe": False, "reason": f"Error scanning file: {str(e)}"}
    finally:
        # Reset stream position for saving later
        file_stream.seek(0)
        
    return {"safe": True, "reason": "File appears clean based on heuristic scan."}
