FROM python:3.12-slim

WORKDIR /workspace
COPY safevm /workspace/safevm
COPY run_tests.sh /workspace/run_tests.sh

RUN pip install --no-cache-dir pytest==8.3.4 \
 && chmod +x /workspace/run_tests.sh

WORKDIR /workspace/safevm
CMD ["bash", "/workspace/run_tests.sh"]

