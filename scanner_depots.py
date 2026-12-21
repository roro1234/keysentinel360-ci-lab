"""Local, offline, bounded review of potential credentials. Never prints matched values."""
import argparse,json,os,re
from datetime import datetime,timezone
from pathlib import Path
RULES={
 'GITHUB_TOKEN':re.compile(r'\bgh[pousr]_[A-Za-z0-9]{30,255}\b'),
 'GITHUB_FINE_GRAINED_TOKEN':re.compile(r'\bgithub_pat_[A-Za-z0-9_]{30,255}\b'),
 'AWS_ACCESS_KEY_ID':re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
 'PRIVATE_KEY_HEADER':re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'),
 'POSSIBLE_LITERAL_CREDENTIAL':re.compile(r'''(?im)\b(?:password|client_secret|api_key|access_token)\s*[:=]\s*["'][^"'\r\n]{12,160}["']'''),
}
EXT={'.py','.js','.ts','.tsx','.jsx','.yml','.yaml','.json','.tf','.tfvars','.ps1','.sh','.bash','.toml','.ini','.cfg','.conf','.xml','.cs','.java','.go','.php','.rb','.pem','.key','.txt'}
SKIP={'.git','node_modules','.venv','venv','__pycache__','vendor'}
def scan(root,label,*,ci=False):
 root=Path(root)
 if root.is_symlink() or not root.is_dir():raise ValueError('Explicit real repository directory required')
 root=root.resolve();findings=[];scanned=0;skipped=0;size=0;limits=False
 for folder,dirs,files in os.walk(root,followlinks=False):
  dirs[:]=sorted(d for d in dirs if d not in SKIP and not (Path(folder)/d).is_symlink())
  for name in sorted(files):
   p=Path(folder)/name
   if p.is_symlink() or not(p.suffix.lower() in EXT or name.startswith('.env')):skipped+=1;continue
   if scanned>=2000 or size>=32*1024*1024:limits=True;break
   try:
    if not p.is_file() or p.stat().st_size>524288:
     if ci:limits=True;break
     skipped+=1;continue
    with p.open('rb') as f:raw=f.read(524289)
    if len(raw)>524288 or size+len(raw)>32*1024*1024:
     if ci:limits=True;break
     skipped+=1;continue
    text=raw.decode('utf-8-sig')
   except (OSError,UnicodeError):
    if ci:limits=True;break
    skipped+=1;continue
   scanned+=1;size+=len(raw)
   for rule,pattern in RULES.items():
    lines=set()
    for match in pattern.finditer(text):
     line=1+text.count('\n',0,match.start())
     if line in lines:continue
     lines.add(line);findings.append({'path':p.relative_to(root).as_posix(),'line':line,'rule':rule,'status':'POTENTIAL_NOT_VALIDATED'})
     if len(findings)>=1000:limits=True;break
    if limits:break
   if limits:break
  if limits:break
 return {'schema_version':1,'kind':'KS360_PIPELINE_SECRETS_REVIEW' if ci else 'KS360_LOCAL_SECRETS_REVIEW','repository_label':label,'recorded_at':datetime.now(timezone.utc).isoformat(),'files_scanned':scanned,'files_skipped':skipped,'limit_reached':limits,'coverage':'SELECTED_WORKING_TREE_FILES_ONLY','secret_values_in_report':False,'network_requests':False,'credential_validity_checked':False,'findings':findings,'limitations':'Heuristic review only. No Git history, archives, binary contents or credential validity check. Empty results do not prove absence of secrets.'}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,required=True);p.add_argument('--label',required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--ci',action='store_true',help='Fail the build on findings or incomplete supported-file review');a=p.parse_args()
 if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',a.label):p.error('Use a descriptive label with letters, digits, dot, dash or underscore')
 if a.out.exists() or a.out.is_symlink():p.error('Output must be a new file')
 report=scan(a.root,a.label,ci=a.ci)
 fd=os.open(a.out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'w',encoding='utf-8') as f:json.dump(report,f,indent=2)
 if a.ci:
  failed = bool(report['findings'] or report['limit_reached'] or not report['files_scanned'])
  print('PIPELINE_GATE='+('FAIL' if failed else 'PASS'))
  return int(failed)
 print('LOCAL_REVIEW_SAVED; MATCHED_VALUES_EXPORTED=NO; NETWORK=NO; VALIDITY_CHECK=NOT_PERFORMED')
 return 0
if __name__=='__main__':raise SystemExit(main())
