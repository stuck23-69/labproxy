# LabProxy

Small advanced intercepting proxy for lab use.  
Built with Grok 4.7.

## Quick start

```bash
git clone https://github.com/YOUR_USERNAME/labproxy.git
cd labproxy
python -m venv .venv
source .venv/bin/activate
pip install -e .
python -m labproxy
+app+App at 0x56128a5acb30)>
2026-12-09T19:10:06.859657+00:00 | proton.vpn.app.gtk.util:44 | INFO | P
proton-core==0.7.4
proton-keyring-linux==0.2.3
proton-vpn-api-core==6.2.0
proton-vpn-daemon==0.14.3
proton-vpn-gtk-app==4.20.0
[hollowaymarcus@archlinux ~]$ cd /home/hollowaymarcus/labproxy
[1]+  Done                       protonvpn-app  (wd: ~)
(wd now: ~/labproxy)
[hollowaymarcus@archlinux labproxy]$ cat > .gitignore << 'EOF'
.venv/
__pycache__/
*.pyc
labproxy_history.jsonl
*.log
.DS_Store
