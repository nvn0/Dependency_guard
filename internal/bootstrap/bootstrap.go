package bootstrap

import (
	"os"
	"path/filepath"
)

// cria uma pasta dentro da home do utilizador (se não existir)
func EnsureDirInHome(dirName string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	path := filepath.Join(home, dirName)

	// MkdirAll já trata do "se não existir"
	err = os.MkdirAll(path, 0755)
	if err != nil {
		return "", err
	}

	return path, nil
}
