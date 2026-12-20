CC ?= cc
CPPFLAGS += -D_DEFAULT_SOURCE -Icore -Iapp
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic
LDLIBS += -lyaml -lpcap -lnetfilter_queue

CORE = core/packet.o core/classify.o
APP = app/main.o app/config.o app/process.o app/log.o app/pcap_source.o app/nfqueue.o
TESTS = tests/test_packet tests/test_live

.PHONY: all clean test
all: vpnfilter

libfilter.a: $(CORE)
	$(AR) rcs $@ $^

vpnfilter: $(APP) libfilter.a
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

tests/test_packet: tests/test_packet.o libfilter.a
	$(CC) $(LDFLAGS) -o $@ $^

tests/test_live: tests/test_live.o app/process.o app/log.o libfilter.a
	$(CC) $(LDFLAGS) -o $@ $^ -lnetfilter_queue

test: vpnfilter $(TESTS)
	./tests/test_packet
	./tests/test_live
	python3 tests/test_app.py

clean:
	rm -f app/*.o app/*.d core/*.o core/*.d tests/*.o tests/*.d $(TESTS) vpnfilter libfilter.a

-include $(CORE:.o=.d) $(APP:.o=.d) $(TESTS:=.d)
