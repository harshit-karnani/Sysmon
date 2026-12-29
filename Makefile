CC := gcc
CFLAGS := -O2 -Wall -Wextra -pthread
LDFLAGS := -lm -pthread
TARGET := sysmon

all: $(TARGET)

$(TARGET): main.c index.html
	$(CC) $(CFLAGS) -o $(TARGET) main.c $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
