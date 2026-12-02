# FreeRADIUS 3.2 with rlm_rest, configured for OpenMFA
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      freeradius freeradius-rest freeradius-utils curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY mods-available/openmfa /etc/freeradius/3.0/mods-available/openmfa
COPY sites-available/openmfa /etc/freeradius/3.0/sites-available/openmfa
COPY clients.conf /etc/freeradius/3.0/clients.conf
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
 && rm -f /etc/freeradius/3.0/sites-enabled/* /etc/freeradius/3.0/mods-enabled/eap \
 && ln -s ../sites-available/openmfa /etc/freeradius/3.0/sites-enabled/openmfa \
 && ln -s ../mods-available/openmfa /etc/freeradius/3.0/mods-enabled/openmfa \
 && echo "# synced from OpenMFA" > /etc/freeradius/3.0/openmfa-clients.conf \
 && chown -R freerad:freerad /etc/freeradius/3.0
EXPOSE 1812/udp 1813/udp
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
