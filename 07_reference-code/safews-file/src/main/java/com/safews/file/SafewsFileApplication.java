package com.safews.file;

import com.safews.file.config.AppProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(AppProperties.class)
public class SafewsFileApplication {
    public static void main(String[] args) {
        SpringApplication.run(SafewsFileApplication.class, args);
    }
}
