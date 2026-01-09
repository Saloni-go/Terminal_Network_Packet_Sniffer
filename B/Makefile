CC = gcc
CFLAGS = -Wall -Wextra
LIBS = -lpcap
TARGET = cshark
SOURCES = cshark.c data_link_layer.c network_layer.c transport_layer.c application_layer.c session_storage.c
HEADERS = cshark.h data_link_layer.h network_layer.h transport_layer.h application_layer.h session_storage.h

$(TARGET): $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES) $(LIBS)

clean:
	rm -f $(TARGET)

.PHONY: clean