ARG BASE_IMAGE=almalinux:9
FROM ${BASE_IMAGE}
ARG PYTHON_PACKAGES="python3.11 python3.11-pip"
ARG PYTHON=python3.11
ARG CORE_VERSION=2.19.5
RUN dnf -y install ${PYTHON_PACKAGES} usbguard && dnf clean all
RUN ${PYTHON} -m venv /opt/ansible && /opt/ansible/bin/pip install --no-cache-dir ansible-core==${CORE_VERSION}
COPY systemctl_fixture.py /usr/bin/systemctl
COPY fixture_init.py /opt/fixture_init.py
COPY run_selected.py /tests/run_selected.py
COPY baselines /tests/baselines
RUN chmod 755 /usr/bin/systemctl && mkdir -p /run/systemd/system
ENV PATH="/opt/ansible/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
ENTRYPOINT ["/opt/ansible/bin/python", "/opt/fixture_init.py"]
