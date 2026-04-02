# Stage 1: Build
FROM ubuntu:24.04 AS builder

# Install build dependencies.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        clang \
        cmake \
        git \
        libbrotli-dev \
        libgflags-dev \
        libgoogle-glog-dev \
        libjsoncpp-dev \
        libssl-dev \
        libzip-dev \
        make \
        nodejs \
        npm \
        openssl \
        uuid-dev \
        zlib1g-dev \
        zipcmp \
        zipmerge \
        ziptool && \
    rm -rf /var/lib/apt/lists/*

# Copy the entire repository except things excluded by .dockerignore
WORKDIR /src
COPY . /src

# Clone and build Drogon from source.
# Explicitly request clang/clang++ as the compiler.
RUN git clone --depth=1 --recursive https://github.com/drogonframework/drogon.git /usr/src/drogon && \
    mkdir -p /usr/src/drogon/build && \
    cd /usr/src/drogon/build && \
    cmake -DCMAKE_BUILD_TYPE=Release \
          -DBUILD_EXAMPLES=OFF \
          -DBUILD_BROTLI=ON \
          -DBUILD_SHARED_LIBS=OFF \
          -DCMAKE_INSTALL_PREFIX=/usr/local \
          -DCMAKE_C_COMPILER=clang \
          -DCMAKE_CXX_COMPILER=clang++ .. && \
    make -j$(nproc) && make install

# Build in Release mode using OpenSSL for crypto.
# Explicitly request clang/clang++ as the compiler.
RUN cd /src && \
    cmake -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_CRYPTO_LIB=OpenSSL \
          -DCMAKE_C_COMPILER=clang \
          -DCMAKE_CXX_COMPILER=clang++ . && \
    make -j$(nproc)

# Minify web assets before packaging.  Install a handful of node-based
# minifiers in the builder stage only; the resulting binary image is free of
# node and npm.
RUN npm install -g \
        html-minifier-terser \
        uglify-js \
        clean-css-cli && \
    cd /src/web && \
    # HTML files: rewrite in place, stripping comments/whitespace and
    # minifying any inline CSS/JS.
    find . -type f -name '*.html' -exec html-minifier-terser \
        --collapse-whitespace \
        --remove-comments \
        --minify-css true \
        --minify-js true \
        -o '{}' '{}' \; && \
    # standalone JS files
    find . -type f -name '*.js' -exec uglifyjs '{}' -c -m -o '{}' \; && \
    # standalone CSS files
    find . -type f -name '*.css' -exec cleancss -o '{}' '{}' \;

# Inspect the executable for its shared library dependencies and stash them in
# `/libs` so they can be brought into the tiny runtime image. A naive copy can
# miss the SONAME that the dynamic loader uses (e.g. libglog.so.1 points at
# libglog.so.0), so we capture both the real file and create a matching symlink
# for the requested name.
RUN mkdir -p /libs && \
    ldd /src/bin/main \
      | awk '/=>/ {print $1, $3}' \
      | grep -v '^(' \
      # Filter out known system libraries that will be provided by the
      # distroless runtime (glibc, ld-linux, libstdc++ etc).
      | grep -vE '^lib(c|m|pthread|dl|rt)\.so' \
      | grep -vE '^(ld\-linux|libgcc_s|libstdc\+\+)\.so' \
      | while read name path; do \
            cp -v "$path" /libs && \
            base=$(basename "$path"); \
            if [ "$base" != "$name" ]; then \
                ln -sf "$base" "/libs/$name"; \
            fi; \
      done || true

# Stage 2: Minimal runtime image using Google's Distroless base.
FROM gcr.io/distroless/cc AS runtime

# We gathered all of the libraries required by `/src/bin/main` in the
# builder stage and stored them under `/libs`. Copy them into the final
# image. Placing them in `/usr/lib` ensures the dynamic loader will
# search them by default; historically `/usr/local/lib` is not on the
# default path in distroless images.
COPY --from=builder /libs /usr/lib

# For extra safety we still export LD_LIBRARY_PATH pointing at the
# directory we populated. This makes the behaviour explicit and also
# covers any future changes where an image might omit `/usr/lib` from
# its default search list.
ENV LD_LIBRARY_PATH=/usr/lib

WORKDIR /app
COPY --from=builder /src/bin/main /app/main
COPY --from=builder /src/web /app/web
COPY --from=builder /src/keys.json.template /app/keys.json.template

# Distroless images do not have a package manager or useradd.  Running
# as root is still safe given the limited attack surface, so we omit user
# creation and continue as the default unprivileged user (UID 0 cannot be
# changed in distroless).

# By default the binary prints usage; override with command line or use
# environment/volume to provide a proper `keys.json` at runtime.
ENTRYPOINT ["/app/main"]
CMD ["--help"]

# Documentation for container operators
# 1. Do **not** bake your real keys.json into this image. The file is
#    explicitly excluded via `.dockerignore` and not copied above.
# 2. When running the container you can mount a keys file like:
#       docker run -v /host/path/keys.json:/app/keys.json save-tool:latest
#    or pass `--keys` to the command line to point somewhere else.
# 3. The default web root is /app/web; you can override with
#    `--webroot` if you mount your own static assets.

# docker run -p 8080:8080 -v "/host/path/keys.json:/app/keys.json" save-tool:latest -keys /app/keys.json -port 8080 -webroot /app/web
