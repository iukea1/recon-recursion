# bbot image with every module dependency pre-installed
FROM blacklanternsecurity/bbot:stable 

# Install all dependencies
RUN bbot --install-all-deps

# Set the default command
ENTRYPOINT ["bbot"]

