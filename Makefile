.PHONY: install test lint clean

install:
	pip install -r requirements.txt

test:
	pytest -v

lint:
	flake8 workflows/ tests/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache

docker:
	docker build -t rumaiiis/security-toolkit-demo .
