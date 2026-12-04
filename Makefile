CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra
TARGET   = vulnwatch
PREFIX  ?= /usr/local

all: $(TARGET)

$(TARGET): src/vulnwatch.c
	$(CC) $(CFLAGS) -o $@ $<

test: $(TARGET)
	@sh tests/run_tests.sh

install: $(TARGET)
	install -Dm755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/$(TARGET)

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(TARGET)

clean:
	rm -f $(TARGET) *.tmp

.PHONY: all test install uninstall clean
