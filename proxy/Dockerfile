FROM nginx:1.30.6-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY 40-aguardar-pki.sh /docker-entrypoint.d/
RUN chmod +x /docker-entrypoint.d/40-aguardar-pki.sh
