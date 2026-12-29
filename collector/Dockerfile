FROM python:3.12-slim
WORKDIR /collector
COPY collector/agent.py /collector/agent.py
RUN useradd -u 10001 -m collector && mkdir /state && chown collector:collector /state
USER collector
ENTRYPOINT ["python", "/collector/agent.py"]
