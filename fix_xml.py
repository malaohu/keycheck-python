import os
import re

files_to_fix = ['server.py', 'simple_app.py', 'keycheck_api.py']
for fname in files_to_fix:
    if not os.path.exists(fname): continue
    with open(fname, 'r', encoding='utf-8') as f:
        content = f.read()

    # Fix request_xml
    pattern1 = r'request_xml = f\"\"\"\<\?xml version=\"1\.0\" encoding=\"utf-16\"\?\>\n\<ActivationRequest .*?\<\/ActivationRequest\>\"\"\"'
    replacement1 = r"""request_xml = f'<ActivationRequest xmlns="http://www.microsoft.com/DRM/SL/BatchActivationRequest/1.0"><VersionNumber>2.0</VersionNumber><RequestType>2</RequestType><Requests><Request><PID>{epid}</PID></Request></Requests></ActivationRequest>'"""
    content = re.sub(pattern1, replacement1, content, flags=re.DOTALL)

    # Fix soap_request
    pattern2 = r'soap_request = f\"\"\"\<\?xml version=\"1\.0\" encoding=\"utf-8\"\?\>\n\<soap:Envelope .*?\<\/soap:Envelope\>\"\"\"'
    replacement2 = r"""soap_request = f'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body><BatchActivate xmlns="http://www.microsoft.com/BatchActivationService"><request><Digest>{digest_b64}</Digest><RequestXml>{request_b64}</RequestXml></request></BatchActivate></soap:Body></soap:Envelope>'"""
    content = re.sub(pattern2, replacement2, content, flags=re.DOTALL)

    # Add User-Agent if not exists
    pattern3 = r"'SOAPAction': 'http://www.microsoft.com/BatchActivationService/BatchActivate'\n\s+\}"
    replacement3 = r"'SOAPAction': 'http://www.microsoft.com/BatchActivationService/BatchActivate',\n            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'\n        }"
    content = re.sub(pattern3, replacement3, content)

    with open(fname, 'w', encoding='utf-8') as f:
        f.write(content)
