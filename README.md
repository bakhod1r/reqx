<p align="center">
  <img src="logo_transparent.png" alt="Reqx Logo" width="300">
</p>

# ⚡ reqx

**reqx** is a fast, fluent, and powerful HTTP client wrapper for Go.

## 🚀 Features

- **Fluent API**: Builder pattern for clean and expressive requests.
- **Lightweight**: Minimal dependencies, built on top of standard `net/http`.
- **Generics Support**: Native support for Go generics to safely decode JSON responses.
- **Robust Retries & Backoff**: Configurable backoff and retry mechanisms.
- **Middleware & Transport**: Easily attach middleware and custom round-trippers.

## 📦 Installation

```bash
go get github.com/bakhod1r/reqx
```

## 🛠 Usage

```go
package main

import (
	"context"
	"fmt"
	"github.com/bakhod1r/reqx"
)

type Todo struct {
	ID    int    `json:"id"`
	Title string `json:"title"`
}

func main() {
	client := reqx.New(reqx.WithBaseURL("https://jsonplaceholder.typicode.com"))

	// Simple GET request using Generics
	todo, err := reqx.Get[Todo](context.Background(), client, "/todos/1")
	if err != nil {
		panic(err)
	}

	fmt.Println(todo.Title)
}
```

## 📜 License

MIT License
