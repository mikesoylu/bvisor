.PHONY: build check check-isolation-vm

build:
	blood build --release -o runb

check:
	blood check
	blood test
	blood lint
	python3 -B tests/coverage_map.py

KERNEL ?= /boot/vmlinuz-$(shell uname -r)
RUNTIME ?= $(CURDIR)/runb
VM_ARGS ?=
DOCKER_VM_ARGS ?=
check-isolation-vm:
	python3 -B tests/device_cgroup.py --runtime "$(RUNTIME)" --kernel "$(KERNEL)" $(VM_ARGS)
	python3 -B tests/docker_engine.py --runtime "$(RUNTIME)" --kernel "$(KERNEL)" --storage-driver overlay2 $(VM_ARGS) $(DOCKER_VM_ARGS)
	python3 -B tests/docker_engine.py --runtime "$(RUNTIME)" --kernel "$(KERNEL)" --rootless $(VM_ARGS) $(DOCKER_VM_ARGS)
	python3 -B tests/docker_engine.py --runtime "$(RUNTIME)" --kernel "$(KERNEL)" --rootless --user-systemd --storage-driver overlay2 $(VM_ARGS) $(DOCKER_VM_ARGS)
