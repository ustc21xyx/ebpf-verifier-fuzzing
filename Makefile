CC       = gcc
CFLAGS   = -Wall -Wextra -Werror -O2 -I.
LDFLAGS  =

# Source files
COMMON_SRC  = src/common/verifier_log.c
GEN_SRC     = src/generators/gen_alu32_bitwise.c \
              src/generators/gen_32_64_boundary.c \
              src/generators/gen_micro.c \
              src/generators/gen_random_body.c

MUTATION_SRC = src/verifier/mutation_engine.c
HARNESS_SRC = src/verifier/verifier_harness.c
TEST_LOG_SRC = tests/test_log_parser.c
TEST_GEN_SRC = tests/test_generators.c
TEST_MUT_SRC = tests/test_mutation.c
TEST_WIT_SRC = tests/test_soundness_witness.c

# Targets
.PHONY: all clean test harness

all: verifier_harness tests/test_log_parser tests/test_generators tests/test_mutation tests/test_soundness_witness

harness: verifier_harness

verifier_harness: $(HARNESS_SRC) $(MUTATION_SRC) $(COMMON_SRC) $(GEN_SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_log_parser: $(TEST_LOG_SRC) $(COMMON_SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_generators: $(TEST_GEN_SRC) $(COMMON_SRC) $(GEN_SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_mutation: $(TEST_MUT_SRC) $(COMMON_SRC) $(GEN_SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_soundness_witness: $(TEST_WIT_SRC) $(COMMON_SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test: tests/test_soundness_witness tests/test_log_parser tests/test_generators tests/test_mutation
	tests/test_soundness_witness
	sudo tests/test_log_parser
	sudo tests/test_generators
	sudo tests/test_mutation

clean:
	rm -f verifier_harness tests/test_log_parser tests/test_generators tests/test_mutation tests/test_soundness_witness

# Quick fuzzing run (5000 iters)
fuzz: verifier_harness
	sudo ./verifier_harness -n 5000

# Micro-programs only
fuzz-micro: verifier_harness
	sudo ./verifier_harness -n 10000 -t micro

# Random body only
fuzz-random: verifier_harness
	sudo ./verifier_harness -n 10000 -t random

# Long fuzzing run (100k iters)
fuzz-long: verifier_harness
	sudo ./verifier_harness -n 100000

# Long programs: stress state pruning (complexity=3, random only)
fuzz-deep: verifier_harness
	sudo ./verifier_harness -n 10000 -t random -c 3

# Coverage-guided mutation mode
fuzz-mutate: verifier_harness
	sudo ./verifier_harness -m -n 100000

# Mutation + long programs (stress state pruning)
fuzz-mutate-long: verifier_harness
	sudo ./verifier_harness -m -n 50000 -c 3
