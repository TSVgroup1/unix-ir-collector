#!/bin/sh
# Unix forensic collection script - READ-ONLY triage for systems where the forensic agent cannot run
# (AIX, Solaris, HP-UX, and any Linux/BSD/macOS host without the agent).
#
# It only READS the system and writes ONE archive (plus a .sha256 file) in the output directory.
# It changes no settings, stops nothing, installs nothing and makes no network connections.
#
# Run as root:
#     sh Unix_Collection_Script.sh                (asks for YES first)
#     sh Unix_Collection_Script.sh -y             (no prompt, for ssh loops / automation)
# Options:
#     -o DIR      output directory (default /var/tmp; needs a few GB free)
#     -d DAYS     look-back for the file timeline and log copies (default 120)
#     -n          do not copy Oracle audit (.aud) files (can be many)
#     -h          help
# Output: DIR/IR_<hostname>_<UTC time>.tar.gz (or .tar.Z) and the same name + .sha256
# Send the archive to your incident response team, then delete it from the host.

PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin:/usr/local/sbin:/opt/csw/bin:/usr/xpg4/bin:$PATH
export PATH
umask 077

ASSUME_YES=0; OUTBASE=/var/tmp; DAYS=120; ORA_AUD=1
FSPRUNE='-fstype nfs -o -fstype nfs3 -o -fstype nfs4 -o -fstype autofs -o -fstype proc -o -fstype procfs -o -fstype sysfs -o -fstype cifs -o -fstype smbfs -o -fstype lofs -o -fstype devfs -o -fstype ctfs -o -fstype objfs -o -fstype mntfs -o -fstype fd -o -fstype sharefs'
ROOTS="${IRC_ROOTS:-/}"

usage() { sed -n '2,20p' "$0"; }

say() { echo "[ir-collect] $*"; }

# run "name" command... -> output to $W/cmd/name.txt (stderr kept)
run() {
  _n=$1; shift
  { echo "# $*"; echo "# collected $(date -u '+%Y-%m-%dT%H:%M:%SZ')"; "$@"; } > "$W/cmd/$_n.txt" 2>&1
}
have() { command -v "$1" >/dev/null 2>&1; }

hash_file() {
  if have sha256sum; then sha256sum "$1" | awk '{print $1}'
  elif have digest; then digest -a sha256 "$1"
  elif have shasum; then shasum -a 256 "$1" | awk '{print $1}'
  elif have openssl; then openssl dgst -sha256 "$1" | awk '{print $NF}'
  elif have csum; then csum -h SHA256 "$1" | awk '{print $1}'
  else cksum "$1" | awk '{print "cksum:"$1}'
  fi
}

# copy a list of files (one path per line on stdin) into $W/files keeping the path
copy_list() {
  while IFS= read -r _f; do
    [ -f "$_f" ] || continue
    _d="$W/files$(dirname "$_f")"
    [ -d "$_d" ] || mkdir -p "$_d" 2>/dev/null
    cp -p "$_f" "$_d/" 2>/dev/null || echo "copy failed: $_f" >> "$W/collection_errors.txt"
  done
}

collect_common() {
  say "system information"
  run uname uname -a
  run hostname hostname
  run date_utc date -u
  run uptime uptime
  run id id
  run df df -k
  run mount mount
  run who who -a
  run w w
  run last_wtmp last
  run ps_ef ps -ef
  have lsof && run lsof_net lsof -nP -i
  run netstat_an netstat -an
  run netstat_rn netstat -rn
  run ifconfig ifconfig -a
  run arp arp -a
  run crontab_root crontab -l

  say "accounts and access"
  for f in /etc/passwd /etc/group /etc/hosts /etc/hosts.equiv /etc/resolv.conf /etc/nsswitch.conf \
           /etc/sudoers /etc/ssh/sshd_config /etc/ssh/ssh_config /etc/inetd.conf /etc/xinetd.conf \
           /etc/services /etc/profile /etc/environment /etc/inittab /etc/syslog.conf /etc/rsyslog.conf \
           /etc/pam.conf /etc/oratab /var/opt/oracle/oratab /etc/security/user /etc/security/login.cfg \
           /etc/default/login /etc/ftpusers /etc/shells /etc/motd /etc/issue; do
    [ -f "$f" ] && echo "$f"
  done | copy_list
  for d in /etc/sudoers.d /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly \
           /var/spool/cron /var/spool/cron/crontabs /var/spool/cron/atjobs /var/spool/at /etc/rc.d /etc/init.d \
           /etc/systemd/system /etc/xinetd.d /etc/profile.d /etc/ld.so.conf.d; do
    [ -d "$d" ] && find "$d" -type f -size -2000 2>/dev/null
  done | copy_list
  # password hashes are never collected: keep only whether a password/lock is set
  if [ -f /etc/shadow ]; then
    awk -F: 'BEGIN{OFS=":"}{h=$2; if(h!="" && h!~/^[*!]/ && h!="NP" && h!~/^\*LK\*/) $2="<HASH-PRESENT>"; print}' /etc/shadow > "$W/cmd/shadow_redacted.txt" 2>/dev/null
  fi
  if [ -f /etc/security/passwd ]; then
    sed 's/^\([[:space:]]*password[[:space:]]*=[[:space:]]*\).*/\1<REDACTED>/' /etc/security/passwd > "$W/cmd/aix_security_passwd_redacted.txt" 2>/dev/null
  fi

  say "user files (keys, histories)"
  awk -F: '{print $1" "$6}' /etc/passwd 2>/dev/null | while read -r _u _h; do
    [ -n "$_h" ] && [ -d "$_h" ] || continue
    for f in .ssh/authorized_keys .ssh/authorized_keys2 .ssh/known_hosts .ssh/config .sh_history .bash_history \
             .ksh_history .zsh_history .history .mysql_history .psql_history .rhosts .shosts .profile .bashrc \
             .bash_profile .kshrc .cshrc .login .forward .viminfo .lesshst; do
      [ -f "$_h/$f" ] && echo "$_h/$f"
    done
    [ -f "$_h/.netrc" ] && echo "$_h/.netrc exists (not copied: may contain passwords)" >> "$W/cmd/netrc_present.txt"
  done | copy_list
}

collect_aix() {
  say "AIX specifics"
  run oslevel oslevel -s
  run prtconf prtconf
  run lslpp lslpp -Lc
  run instfix_latest instfix -i
  run lssrc lssrc -a
  run genkex genkex
  run lsuser lsuser -a ALL
  run lsgroup lsgroup ALL
  run errpt errpt -a
  run failedlogin who /etc/security/failedlogin
  run lastlog_aix cat /etc/security/lastlog
  run lsattr_sys lsattr -El sys0
  run audit_query audit query
  run netstat_Aan netstat -Aan
  run lsvg lsvg
  run lsfs lsfs
  run lsdev lsdev
  run lsitab lsitab -a
  [ -f /etc/security/audit/config ] && echo /etc/security/audit/config | copy_list
}

collect_solaris() {
  say "Solaris specifics"
  run showrev showrev -a
  run prtconf prtconf
  run pkginfo pkginfo -l
  have pkg && run pkg_list pkg list
  run svcs svcs -a
  run svcs_x svcs -xv
  run modinfo modinfo
  run zoneadm zoneadm list -cv
  run ipadm ipadm show-addr
  run dladm dladm show-link
  run netstat_inet netstat -an -f inet
  run logins logins -x
  run auditconfig auditconfig -getcond
  run eeprom eeprom
  run loginlog cat /var/adm/loginlog
  run sulog cat /var/adm/sulog
  run inetadm inetadm
  have ipfstat && run ipfstat ipfstat -io
}

collect_hpux() {
  say "HP-UX specifics"
  run swlist swlist -l product
  run model model
  run lastb lastb
  run ioscan ioscan -fn
  run kmadmin kcmodule
}

collect_linux() {
  say "Linux specifics"
  have systemctl && run systemctl_units systemctl list-unit-files --no-pager
  have systemctl && run systemctl_timers systemctl list-timers --all --no-pager
  have ss && run ss ss -anp
  have ip && run ip_addr ip addr
  run lsmod lsmod
  have rpm && run rpm_qa rpm -qa --last
  have dpkg && run dpkg_l dpkg -l
  have lastlog && run lastlog lastlog
  have lastb && run lastb lastb
  have journalctl && run journal_auth journalctl -q --no-pager -t sshd -t sudo -t su --since "-${DAYS} days"
  have auditctl && run auditctl auditctl -l
}

collect_logs() {
  say "logs modified in the last $DAYS days"
  for d in /var/adm /var/log /var/audit /audit /var/ras /var/spool/mqueue /var/apache2 /var/opt; do
    [ -d "$d" ] && find "$d" \( $FSPRUNE \) -prune -o -type f -mtime -"$DAYS" -size -2000000 -print 2>/dev/null
  done | grep -v '/var/opt/.*\.\(dbf\|ctl\|redo\)$' | copy_list

  say "web server and Oracle logs"
  for r in $ROOTS; do
    find "$r" \( $FSPRUNE \) -prune -o -type f -mtime -"$DAYS" -size -2000000 \( \
         -name 'access_log*' -o -name 'access.log*' -o -name 'ssl_access*' -o -name 'ssl_request_log*' \
         -o -name 'error_log*' -o -name 'error.log*' -o -name 'catalina.out*' -o -name 'localhost_access_log*' \
         -o -name 'SystemOut*.log' -o -name 'SystemErr*.log' -o -name 'http_plugin.log' \
         -o -name 'alert_*.log' -o -name 'listener*.log' -o -name 'sqlnet.log' -o -name 'log.xml' \
         -o -name 'sqlnet.ora' -o -name 'listener.ora' -o -name 'tnsnames.ora' \) -print 2>/dev/null
  done | grep -v '^/proc/' | copy_list
  if [ "$ORA_AUD" -eq 1 ]; then
    for r in $ROOTS; do
      find "$r" \( $FSPRUNE \) -prune -o -type f -name '*.aud' -mtime -"$DAYS" -size -20000 -print 2>/dev/null
    done | head -200000 | copy_list
  fi
}

collect_timeline() {
  say "file timeline (modified in the last $DAYS days) - this can take a while"
  for r in $ROOTS; do
    find "$r" \( $FSPRUNE \) -prune -o -mtime -"$DAYS" -ls 2>/dev/null
  done | grep -v ' /proc/' > "$W/cmd/timeline_mtime_${DAYS}d.txt"
  say "set-uid / set-gid files"
  for r in $ROOTS; do
    find "$r" \( $FSPRUNE \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -ls 2>/dev/null
  done > "$W/cmd/suid_sgid.txt"
  say "temporary directories (files are copied, up to 20 MB each, with SHA-256)"
  : > "$W/cmd/tmp_files_sha256.txt"
  for d in /tmp /var/tmp /dev/shm /usr/tmp; do
    [ -d "$d" ] || continue
    find "$d" -type f -size -40000 2>/dev/null | grep -v "^$OUTBASE/IR_" | while IFS= read -r f; do
      echo "$(hash_file "$f")  $f" >> "$W/cmd/tmp_files_sha256.txt"
      echo "$f"
    done
  done | copy_list
}

main() {
  while getopts "yo:d:nh" opt; do
    case $opt in
      y) ASSUME_YES=1 ;;
      o) OUTBASE=$OPTARG ;;
      d) DAYS=$OPTARG ;;
      n) ORA_AUD=0 ;;
      h) usage; exit 0 ;;
      *) usage; exit 2 ;;
    esac
  done
  case "$DAYS" in ''|*[!0-9]*) echo "-d needs a number of days"; exit 2 ;; esac
  [ "$(id | sed 's/^uid=\([0-9]*\).*/\1/')" = "0" ] || echo "WARNING: not running as root - many files will be unreadable."
  [ -d "$OUTBASE" ] || { echo "Output directory $OUTBASE does not exist"; exit 2; }
  OS=$(uname -s)
  HOST=$(hostname 2>/dev/null | sed 's/[^A-Za-z0-9._-]/_/g')
  TS=$(date -u '+%Y%m%dT%H%M%SZ')
  NAME="IR_${HOST}_${TS}"

  echo "Read-only forensic collection on $HOST ($OS)."
  echo "It reads system information, accounts, persistence, logs of the last $DAYS days and a file timeline,"
  echo "and writes one archive to $OUTBASE/$NAME.tar.gz. Nothing on the system is changed."
  df -k "$OUTBASE" 2>/dev/null | tail -1
  if [ "$ASSUME_YES" -ne 1 ]; then
    printf 'Type YES to start: '; read -r ans
    [ "$ans" = "YES" ] || { echo "Cancelled. Nothing was written."; exit 0; }
  fi

  W="$OUTBASE/$NAME"
  mkdir -p "$W/cmd" "$W/files" || exit 1
  echo "$OS $HOST $TS days=$DAYS" > "$W/collection_info.txt"
  date -u '+start %Y-%m-%dT%H:%M:%SZ' >> "$W/collection_info.txt"

  collect_common
  case "$OS" in
    AIX) collect_aix ;;
    SunOS) collect_solaris ;;
    HP-UX) collect_hpux ;;
    Linux) collect_linux ;;
  esac
  collect_logs
  collect_timeline
  date -u '+end %Y-%m-%dT%H:%M:%SZ' >> "$W/collection_info.txt"

  say "packing"
  cd "$OUTBASE" || exit 1
  if have gzip; then
    tar cf - "$NAME" 2>>"$W.tar.errors" | gzip -c > "$NAME.tar.gz"; ARC="$NAME.tar.gz"
  else
    tar cf "$NAME.tar" "$NAME" 2>>"$W.tar.errors"; compress -f "$NAME.tar" 2>/dev/null; ARC="$NAME.tar.Z"
    [ -f "$ARC" ] || ARC="$NAME.tar"
  fi
  [ -s "$W.tar.errors" ] || rm -f "$W.tar.errors"
  rm -rf "$W"
  echo "$(hash_file "$ARC")  $ARC" > "$ARC.sha256"
  echo
  echo "Done. Archive: $OUTBASE/$ARC ($(ls -l "$ARC" | awk '{print $5}') bytes)"
  echo "SHA-256:      $(cat "$ARC.sha256")"
  echo "Send it to your IR team, then delete it: rm -f '$OUTBASE/$ARC' '$OUTBASE/$ARC.sha256'"
}

# Runs only when executed as a file (sh Unix_Collection_Script.sh), not when pasted into a shell.
case "$0" in
  *Unix_Collection_Script*|*ir_collect*) main "$@" ;;
esac
