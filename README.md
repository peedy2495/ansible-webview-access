# ansible-webview-access

Installiert den Linux-AT-SPI-Gastdienst für [LibVirt WebControl](https://github.com/peedy2495/LibVirt-WebControl). Laufzeitkommunikation über HTTPS mit Token und Zertifikatsprüfung; SSH wird nur zum Deployment benötigt.

## Einbindung

Ubuntu 22.04/24.04 mit systemd, Ansible ≥ 2.13 und Facts verwenden:

```yaml
- hosts: desktops
  gather_facts: true
  roles:
    - role: ansible-webview-access
      tags: [never, webview-access]
```

Die Rolle ist mit diesem Eintrag standardmäßig deaktiviert. Semaphore/Ansible-Tags:

- `webview-access`: nur den Gastdienst ausrollen.
- `all,webview-access`: den normalen Rollout einschließlich Gastdienst ausführen.

Ohne `never`-Tag oder bei direktem Import läuft die Rolle regulär.

Im Entwicklungs-Playbook `desktop-software-all.yml` ist die Rolle bewusst ohne `never` eingebunden: Sie läuft dort im normalen vollständigen Rollout mit. Andere Playbooks bleiben unverändert.

## Variablen

```yaml
webview_access_bind_address: "{{ ansible_facts.default_ipv4.address }}"
webview_access_port: 17890
webview_access_install_spice_vdagent: true
webview_access_rotate_certificate: false
webview_access_enable_toolkit_accessibility: true
```

Bind-Adresse bei mehreren Interfaces ausdrücklich setzen. Sie muss vom App-Host erreichbar sein. Die Rolle installiert Pakete, Helper und systemd-Dienst, erzeugt einen individuellen Token und einen TLS-Schlüssel und erhält diese bei weiteren Durchläufen. Zertifikate werden bei geänderter IP, Ablauf innerhalb von 30 Tagen, neuem Schlüssel oder ausdrücklicher Rotation erneuert. Private Dateien liegen mit Modus 0600 in `/etc/libvirt-webcontrol/`.

Nach dem Deployment müssen Token und öffentliches Zertifikat geschützt in die Gast-Zuordnung des App-Hosts übernommen werden. Die Rolle konfiguriert ausschließlich den Gast: keine App-Installation, keine Host-Zuordnung, keine Firewall- oder VM-Hardwareänderung. Ein Zertifikatswechsel erfordert eine Aktualisierung der gepinnten Zertifikatsdatei auf dem App-Host.

Der Dienst wählt die aktive grafische Sitzung auf `seat0` und führt AT-SPI-Zugriffe als deren Benutzer aus. Die Anwendungen müssen Accessibility veröffentlichen. Der Dienst benötigt root nur für Sitzungswahl und Benutzerwechsel. `spice-vdagent` unterstützt die Auflösungsanpassung; er liefert keinen Accessibility-Tree.

Die Rolle aktiviert standardmäßig `org.gnome.desktop.interface toolkit-accessibility` als dconf-Vorgabe mit Sperre für Desktop und Debian/Ubuntu-GDM. Sie startet keinen Screenreader. Bestehende Benutzerprofile bleiben erhalten; `system-db:local` wird ergänzt. Neben `dconf update` wird bei vorhandenem `/usr/share/gdm/generate-config` GDMs separate Datenbank neu erzeugt. GDM wird nicht neu gestartet. Bereits laufende Desktops müssen für ein neu angelegtes Profil gegebenenfalls neu angemeldet werden.

Die kompilierte Desktop-Datenbank `/etc/dconf/db/local` erhält ausdrücklich Modus `0644`, auch nach jedem Compile-Handler. Bereits vorhandene unlesbare Dateien werden repariert. Damit bleibt die Datenbank auch bei gehärteter umask für Desktopbenutzer lesbar.

Mit `webview_access_enable_toolkit_accessibility: false` werden nur die vier eigenen Vorgabe-/Sperrdateien entfernt; vorhandene Benutzerpräferenzen und Profilreferenzen bleiben erhalten. Der Gastdienst unterstützt Protokoll 3 mit Objektaktionen, Fokus, Texteingabe und begrenzten AT-SPI-Tastatursequenzen auf X11. Bei einem privaten GDM-Sitzungsbus verwendet er dessen tatsächliche Adresse.

## Prüfen

```sh
ansible-playbook tests/playbook.yml -i localhost, --syntax-check
ansible-playbook tests/playbook.yml -i localhost, --list-tasks
ansible-playbook tests/playbook.yml -i localhost, --list-tasks --tags webview-access
ansible-playbook tests/development.yml -i localhost, --list-tasks
python3 tests/check_role.py
```

Die Test-Playbooks dienen zur Syntax- und Tag-Prüfung. Nicht ohne passende Zielkonfiguration als Deployment starten. `--check` lässt Laufzeitprüfungen, Zertifikatserzeugung und Dienststarts aus.

Der Helper wird mit `guest/agent.py` aus LibVirt WebControl synchron gehalten. MIT-Lizenz.
