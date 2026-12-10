FROM node:24-alpine
WORKDIR /app
COPY server.js ./
RUN mkdir -p data
EXPOSE 3000
ENV PORT=3000
CMD ["node", "server.js"]
