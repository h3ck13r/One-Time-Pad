CC = gcc
# CFLAGS = -Wall -Wextra -Werrors -std=c17 -g
CFLAGS = -std=c17 -g

SRC_DIR = src
BUILD_DIR = build
SRC := $(wildcard $(SRC_DIR)/*.c)
OBJ := $(SRC:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)
EXE = otp

.PHONY: all leaks style rebuild clean

all: $(EXE)

$(EXE): $(OBJ)
	$(CC) $^ -o $@

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $@

leaks: $(EXE)
	valgrind \
	--show-error-list=yes --leak-check=full \
	--show-leak-kinds=all --track-origins=yes \
	./$(EXE)

style:
	clang-format -n $(SRC_DIR)/*.c $(SRC_DIR)/*.h
	clang-format -i $(SRC_DIR)/*.c $(SRC_DIR)/*.h

rebuild: clean all

clean:
	rm -rf $(BUILD_DIR) ./$(EXE)
