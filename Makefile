PROG="inject_eh"
INC=-I/usr/include/x86_64-linux-gnu/
CFLAGS=-O2 -g -D__TARGET_ARCH_x86_64

all:
	clang $(CFLAGS) -target bpf -c $(PROG).bpf.c -o $(PROG).bpf.o $(INC)
	clang $(CFLAGS) -o $(PROG) $(PROG).c -lbpf -Wl,-rpath,/usr/lib64 $(INC)


clean:
	rm -f $(PROG) $(PROG).bpf.o