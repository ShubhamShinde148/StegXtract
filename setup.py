from setuptools import setup, find_packages

setup(
    name='stegxtract',
    version='1.0.0',
    description='StegXtract - Ultimate Steganography CTF Forensics Tool',
    author='StegXtract Team',
    packages=find_packages(),
    install_requires=[
        'Pillow>=10.0.0',
        'numpy>=1.24.0',
        'scipy>=1.10.0',
        'fpdf2>=2.7.0',
        'colorama>=0.4.6'
    ],
    entry_points={
        'console_scripts': [
            'stegxtract=stegxtract:main',
        ],
    },
    python_requires='>=3.8',
)
