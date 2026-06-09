from setuptools import setup, find_packages

setup(
    name="h_s_side",
    version="1.0.0",
    description="H_S_SIDE — Side-Channel Attack Vector Static Analysis & Detection Tool",
    author="SwiftSafe",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "psutil>=5.9.0",
    ],
    entry_points={
        "console_scripts": [
            "sidechannel-tool=sidechannel_tool.main:main",
        ],
    },
    package_data={
        "": ["data/*.json"],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Topic :: Security",
        "Environment :: Console",
    ],
)
