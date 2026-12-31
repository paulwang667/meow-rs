FROM scratch
ADD alpine.tar.gz /
COPY pkgs /offline
RUN apk --repositories-file /dev/null --no-network --no-progress --force-non-repository add /offline/*.apk
ADD --chown=65532:65532 linux-x86_64.tar.gz /opt/
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["python3","-EsB","/opt/linux-x86_64/runner/drill.py"]
