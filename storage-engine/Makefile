OBJ_DIR := ./target

.PHONY: all build clean

all: build

build:
	mvn clean package -DskipTests

run:
	mvn spring-boot:run

clean:
	mvn clean
