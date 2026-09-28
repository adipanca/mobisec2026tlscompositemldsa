OQS_PREFIX := ../setup/oqs-install
CC := cc
CFLAGS := -O2 -Wall -Wextra -I$(OQS_PREFIX)/include
LDFLAGS := -L$(OQS_PREFIX)/lib -loqs -lcrypto -lpthread

composite_demo: composite_demo.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f composite_demo

.PHONY: clean
