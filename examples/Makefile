CC ?= gcc
CFLAGS ?= -O1 -g0 -Wall

TARGETS = demo_crackme_pie demo_crackme_stripped demo_workbench_nopie

all: $(TARGETS)

demo_crackme_pie: demo_crackme.c
	$(CC) $(CFLAGS) -pie -fPIE -o $@ $<

demo_crackme_stripped: demo_crackme.c
	$(CC) $(CFLAGS) -pie -fPIE -s -o $@ $<

demo_workbench_nopie: demo_workbench.c
	$(CC) $(CFLAGS) -no-pie -fno-pie -o $@ $< -lm

clean:
	rm -f $(TARGETS)
