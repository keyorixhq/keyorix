# Keyorix Examples

This directory contains comprehensive examples demonstrating the key features of the Keyorix secrets management system.

## Available Examples

### 1. 🚀 [System Initialization](system_init/)
**File**: `system_init/main.go`

Demonstrates the complete system setup and validation process:
- System initialization and validation
- File structure verification
- Available commands overview
- Configuration structure
- Security best practices

**Run**: `go run examples/system_init/main.go`

### 2. 🏗️ [New Architecture](new-architecture/)
**File**: `new-architecture/main.go`

Demonstrates the new clean architecture with core package:
- Core service initialization
- Clean separation of concerns
- Modern Go patterns
- Unified storage interface

**Run**: `go run examples/new-architecture/main.go`

### 3. 🔐 [Secret CRUD Operations](secret_crud/)
**File**: `secret_crud/main.go`

Demonstrates comprehensive secret management operations using the new core package:
- Creating secrets with metadata
- Retrieving secret information
- Updating existing secrets
- Listing and filtering secrets
- Working with temporary secrets
- Best practices for secret management

**Run**: `go run examples/secret_crud/main.go`

## Getting Started

### Prerequisites

1. **Initialize Keyorix** (for system_init example):
   ```bash
   keyorix system init
   ```

2. **Go Environment**: Ensure you have Go installed and the project dependencies:
   ```bash
   go mod tidy
   ```

### Running Examples

Each example is self-contained and can be run independently:

```bash
# System initialization example
go run examples/system_init/main.go

# New architecture example
go run examples/new-architecture/main.go

# Secret CRUD operations example
go run examples/secret_crud/main.go
```

## Example Structure

```
examples/
├── README.md                    # This file
├── system_init/
│   ├── main.go                 # System initialization demo
│   └── README.md               # Detailed documentation
├── new-architecture/
│   └── main.go                 # New architecture demonstration
└── secret_crud/
    ├── main.go                 # Secret CRUD operations demo
    └── README.md               # Detailed documentation
```

## What You'll Learn

### System Management
- How to initialize a Keyorix system
- Configuration file structure and options
- File permission management
- System validation and auditing
- Security best practices

### Encryption
- AES-256-GCM encryption implementation
- Key management (KEK/DEK)
- Database integration with GORM
- Encryption status and validation

### CLI Usage
- System management commands
- Encryption management commands
- Validation and auditing tools
- Interactive setup options

## Real-World Usage Patterns

### Development Workflow
1. **Initialize**: `keyorix-server admin init --certificates self-signed` on the host (a plain `admin init` writes the private-ca default and no `certs/server.crt`), then `keyorix system init` against the running server
2. **Validate**: `keyorix-server admin validate`
3. **Use**: Start storing and retrieving secrets

### Production Deployment
1. **Secure Setup**: Enable all security features
2. **TLS Configuration**: Set up certificates
3. **Key Management**: Secure key storage and rotation
4. **Monitoring**: Regular validation and auditing

### Maintenance Tasks
1. **Key Rotation**: `keyorix-server admin encryption rotate`
2. **System Validation** (config, file permissions, keys, database): `keyorix-server admin validate`
3. **Backup Procedures**: Secure key and database backups

## Troubleshooting

### Common Issues

1. **Permission Errors or Missing Files**:
   ```bash
   keyorix-server admin validate
   ```

2. **Encryption Issues**:
   ```bash
   keyorix-server admin encryption validate
   ```

### Debug Mode

Enable detailed logging:
```bash
export KEYORIX_DEBUG=true
go run examples/system_init/main.go
```

## Additional Resources

- **System Setup Guide**: `../SYSTEM_SETUP.md`
- **Encryption Documentation**: `../internal/encryption/README.md`
- **Configuration Reference**: `../docs/CONFIGURATION.md`

## Contributing

When adding new examples:
1. Create a new directory under `examples/`
2. Include a `main.go` file with the example code
3. Add a `README.md` with detailed documentation
4. Update this main README with the new example
5. Ensure examples are self-contained and well-documented

## Support

If you encounter issues with the examples:
1. Check the individual example README files
2. Run `keyorix-server admin validate` for system issues (it also checks file permissions)
3. Run `keyorix-server admin encryption validate` for encryption issues
4. Review the main documentation files