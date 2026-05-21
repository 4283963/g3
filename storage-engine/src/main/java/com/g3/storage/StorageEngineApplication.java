package com.g3.storage;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableAsync;

@SpringBootApplication
@EnableAsync
public class StorageEngineApplication {
    public static void main(String[] args) {
        SpringApplication.run(StorageEngineApplication.class, args);
    }
}
