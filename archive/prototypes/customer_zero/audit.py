# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

import json,subprocess,re
from pathlib import Path
files=[Path(p) for p in subprocess.check_output(['git','ls-files','runtime'],text=True).splitlines() if p.endswith(('.c','.cpp','.h','.hpp'))]
groups={}
for p in files:
 t=p.read_text()
 group='/'.join(p.parts[:2])
 if group not in groups:groups[group]={'n':0,'direct_headers':[],'branches':{},'platform_include':[]}
 d=groups[group];d['n']+=1
 if re.search(r'^\s*#\s*include\s*[<"](?:windows\.h|winbase\.h|unistd\.h|sys/[^>"]+|fcntl\.h|fileapi\.h|[a-zA-Z]+api\.h)[>"]',t,re.I|re.M):d['direct_headers'].append(str(p))
 if re.search(r'#\s*include\s*.*platform/',t):d['platform_include'].append(str(p))
 hits=re.findall(r'^\s*#\s*(?:if|elif|ifdef|ifndef)\b.*?\b(?:_WIN32|_WIN64|__APPLE__|__linux__|__unix__|__FreeBSD__)\b',t,re.M)
 if hits:d['branches'][str(p)]=len(hits)
print(json.dumps(groups))