# Kavix Linux — build / install
# Dev VM:   sudo make install && sudo make postinst
# ISO tree: make install DESTDIR=<kali-live>/kali-config/common/includes.chroot   (done by iso/build-iso.sh)

DESTDIR ?=
PY      := $(DESTDIR)/usr/lib/python3/dist-packages/kavix
SHARE   := $(DESTDIR)/usr/share/kavix

.PHONY: help test test-kali lint dev-config install uninstall postinst clean

help:
	@echo "targets: test test-kali lint dev-config install uninstall postinst clean"

test:
	python3 -m pytest -q tests/unit

test-kali:
	KAVIX_INTEGRATION=1 python3 -m pytest -q tests

lint:
	python3 -m compileall -q src tests

dev-config:
	@mkdir -p dev/watch dev/run
	@printf '[daemon]\nsocket = "%s/dev/run/kavixd.sock"\ndatabase = "%s/dev/events.db"\nscan_workers = 2\n\n[watcher]\ndirs = ["%s/dev/watch"]\n\n[quarantine]\nvault = "%s/dev/vault"\n\n[engines]\nhash_db = "%s/packaging/signatures/sha256.txt"\n' \
	  "$(CURDIR)" "$(CURDIR)" "$(CURDIR)" "$(CURDIR)" "$(CURDIR)" > dev/kavix-dev.toml
	@echo "wrote dev/kavix-dev.toml — run: scripts/kxd --config dev/kavix-dev.toml"

install:
	install -d -m 0755 $(PY)/engines $(SHARE)/signatures $(SHARE)/demos $(DESTDIR)/usr/lib/kavix
	install -m 0644 src/kavix/*.py $(PY)/
	install -m 0644 src/kavix/engines/*.py $(PY)/engines/
	install -D -m 0755 bin/kavix $(DESTDIR)/usr/bin/kavix
	install -D -m 0755 bin/kavix-notify $(DESTDIR)/usr/bin/kavix-notify
	install -D -m 0755 bin/kavixd $(DESTDIR)/usr/sbin/kavixd
	install -D -m 0644 packaging/systemd/kavixd.service $(DESTDIR)/usr/lib/systemd/system/kavixd.service
	install -D -m 0644 packaging/sysctl/90-kavix-hardening.conf $(DESTDIR)/etc/sysctl.d/90-kavix-hardening.conf
	install -D -m 0644 packaging/xdg/kavix-notify.desktop $(DESTDIR)/etc/xdg/autostart/kavix-notify.desktop
	install -D -m 0644 packaging/xdg/kavix-center.desktop $(DESTDIR)/usr/share/applications/kavix-center.desktop
	install -D -m 0644 packaging/xdg/kavix-scan-downloads.desktop $(DESTDIR)/usr/share/applications/kavix-scan-downloads.desktop
	install -D -m 0644 packaging/icons/kavix.svg $(DESTDIR)/usr/share/icons/hicolor/scalable/apps/kavix.svg
	install -m 0644 packaging/signatures/sha256.txt $(SHARE)/signatures/sha256.txt
	install -m 0755 demos/fake_miner.sh demos/zombie_demo.py demos/deadlock_demo.py $(SHARE)/demos/
	install -m 0755 packaging/postinst.sh $(DESTDIR)/usr/lib/kavix/postinst.sh
	install -m 0755 packaging/prerm.sh $(DESTDIR)/usr/lib/kavix/prerm.sh
	@if [ -z "$(DESTDIR)" ] && [ -f /etc/kavix/kavix.toml ]; then \
	  install -m 0644 packaging/etc/kavix.toml /etc/kavix/kavix.toml.new; \
	  echo "kept your /etc/kavix/kavix.toml (new default saved as kavix.toml.new)"; \
	else install -D -m 0644 packaging/etc/kavix.toml $(DESTDIR)/etc/kavix/kavix.toml; fi
	@echo "installed. Next (on a real system): sudo make postinst"

postinst:
	sh packaging/postinst.sh

uninstall:
	-sh packaging/prerm.sh
	rm -rf $(PY) $(SHARE) $(DESTDIR)/usr/lib/kavix
	rm -f $(DESTDIR)/usr/bin/kavix $(DESTDIR)/usr/bin/kavix-notify $(DESTDIR)/usr/sbin/kavixd \
	  $(DESTDIR)/usr/lib/systemd/system/kavixd.service $(DESTDIR)/etc/sysctl.d/90-kavix-hardening.conf \
	  $(DESTDIR)/etc/xdg/autostart/kavix-notify.desktop $(DESTDIR)/usr/share/applications/kavix-center.desktop \
	  $(DESTDIR)/usr/share/applications/kavix-scan-downloads.desktop $(DESTDIR)/usr/share/icons/hicolor/scalable/apps/kavix.svg
	@echo "removed program files (config in /etc/kavix and data in /var/lib/kavix* kept)"

clean:
	rm -rf dev build .pytest_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
