# SUTRA - Google Cloud Run Container (Nginx Alpine)
FROM nginx:alpine

# Remove default Nginx website configuration
RUN rm -f /etc/nginx/conf.d/default.conf

# Copy custom Nginx configuration configured for Cloud Run (port 8080 & strict CSP)
COPY nginx.conf /etc/nginx/conf.d/default.conf

# Copy production built artifacts from dist/ directory into Nginx web root
COPY dist /usr/share/nginx/html

# Cloud Run standard listening port
EXPOSE 8080

# Start Nginx in foreground
CMD ["nginx", "-g", "daemon off;"]
