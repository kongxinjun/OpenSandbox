# Sandbox image for execd's Jupyter /code routes: a Jupyter server on
# 127.0.0.1:54321 (token "hunt") started by the entrypoint; execd is injected
# by the server as usual and reaches it through JUPYTER_HOST/JUPYTER_TOKEN.
# execd skips the kernel spec named "python3", so the kernel is registered as "python".
FROM python:3.11-slim
RUN pip install --no-cache-dir jupyter_server ipykernel && python -m ipykernel install --name python --display-name Python
ENV JUPYTER_HOST=http://127.0.0.1:54321 JUPYTER_TOKEN=hunt
CMD ["sh", "-c", "jupyter server --ip=127.0.0.1 --port=54321 --ServerApp.token=hunt --allow-root --no-browser >/tmp/jupyter.log 2>&1 & exec sleep infinity"]
