GGUF Security Audit
Verificare locală pentru fișiere .gguf, înainte de rulare

CE ESTE
GGUF Security Audit este un skill gratuit, pentru comunitate, care ajută la verificarea statică a fișierelor .gguf înainte de a fi încărcate într-un runtime. Scriptul NU execută modelul. Citește fișierul și caută semnale de risc în structura și metadatele acestuia.

Este gândit pentru uz local/offline și necesită Python 3.

CE RISCURI CAUTĂ

comenzi ascunse în chat_template sau în metadata;

trucuri Jinja/SSTI în șabloanele de chat;

prompt injection ascuns în textul asociat modelului;

URL-uri suspecte;

blob-uri base64 foarte lungi;

bytes adăugați după ultimul tensor.

Rezultatele sunt prezentate ca un rezumat cu alerte și cu „coverage” (ce a fost verificat, ce a fost incomplet, ce NU a fost verificat). Scopul este să te ajute să decizi dacă merită să investighezi mai atent înainte de rulare.

GRATUIT PENTRU COMUNITATE
Acest pachet este distribuit gratuit pentru comunitate. Poate fi folosit, copiat și adaptat liber în scopuri de verificare locală.

CONȚINUTUL ARHIVEI

SKILL.md

scripts/gguf_audit.py

README.txt

CUM ÎL FOLOSEȘTI DIRECT CU PYTHON 3 (FĂRĂ AGENT)

Dezarhivează arhiva.

Deschide un terminal în folderul dezarhivat.

Rulează scriptul indicând fișierul .gguf sau folderul în care îți ții modelele.

Exemple generale:

python3 scripts/gguf_audit.py "cale-catre-model.gguf"

sau, pentru un folder:

python3 scripts/gguf_audit.py "cale-catre-model-sau-folder"

Pe Windows, dacă python3 nu este disponibil, folosește:

python scripts\gguf_audit.py "cale-catre-model-sau-folder"

Dacă calea conține spații, păstrează ghilimelele.

CUM ÎL FOLOSEȘTI CU UN AGENT (CLAUDE CODE, OPENCODE, CODEX)
Skill-ul funcționează cu Claude Code, OpenCode și Codex. Fișierul SKILL.md descrie skill-ul, iar scriptul principal este scripts/gguf_audit.py.

Pași generali:

Pune folderul skill-ului într-o locație pe care agentul o poate citi, conform modului în care îți configurezi agentul.

Cere agentului să ruleze skill-ul GGUF Security Audit pe „cale-catre-model.gguf” sau pe „cale-catre-model-sau-folder”.

Verifică rezumatul și alertele afișate.

Nu este nevoie de agent pentru utilizarea de bază. Poți rula scriptul direct cu Python 3.

NOTĂ IMPORTANTĂ
Scanarea este statică și euristică. Un rezultat fără alerte nu este o garanție absolută că fișierul este sigur. O alertă nu înseamnă automat că fișierul este malițios; poate indica doar o construcție neobișnuită care trebuie verificată manual.

Rulează verificarea local, interpretează rezultatele cu atenție și nu rula fișiere .gguf din surse necunoscute fără o investigație suplimentară.
